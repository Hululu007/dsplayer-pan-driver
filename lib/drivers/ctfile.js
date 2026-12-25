'use strict';
// 城通网盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/ctfile.dart        CtfileConnector（v1 REST + 公开分享 + 密码登录）
//   lib/data/providers/ctfile_web.dart    CtfileWeb（ctfile_session 换 v4 短令牌）
//   lib/domain/ctfile_captcha.dart        官方托管验证（见 ctfile_captcha.js）
//   lib/domain/auth.dart                  plausible/normalize/WebLoginTarget/LinkParser 的 ctfile 分支
// 无状态化（唯一偏差）：凭据随请求下发、v4 令牌与分享 access_pass 缓存在驱动实例内存、
// 变化经 authPatch 带回。分享安全验证（altcha/turnstile）走契约 §四 的 web 描述抛 NeedWeb。
// 未移植：上传/删除/移动/重命名/建分享。

const { AppError, LoginRequired, NeedWeb, requireThat } = require('../core/errors');
const { form, ifEmpty, jStr, jInt, jBool, jObj, objects, newId } = require('../core/json');
const http = require('../core/http');
const { guarded } = require('../core/retry');
const { LoginCookieJar } = require('../core/cookie_jar');
const { cookiePairs, CONTROL } = require('../core/credentials');
const { checkedCloudUrl } = require('../core/token_session');
const { CloudBrowserUa } = require('../core/ua_pool');
const { parts } = require('../core/links');
const { unescapeDisplayName } = require('../core/html');
const { CtfileCaptchaChallenge, CtfileCaptchaProof } = require('./ctfile_captcha');

const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const REST = 'https://rest.ctfile.com/v1';
const WEB_API = 'https://webapi.ctfile.com';
const HEADERS = {
  'User-Agent': DESKTOP_UA,
  Referer: 'https://www.ctfile.com/',
};

const CTFILE_HOSTS = ['ctfile.com', 'ctfile.cn', '400gb.com', '545c.com', 'pipipan.com'];

const isCtfileHost = (host) => {
  const normalized = String(host).toLowerCase().replace(/^www\./, '');
  return CTFILE_HOSTS.some((h) => normalized === h || normalized.endsWith(`.${h}`));
};

/** 新旧凭据的差异（只回变化的键）。 */
function changedKeys(before, after) {
  const patch = {};
  for (const [k, v] of Object.entries(after ?? {})) {
    if (before?.[k] !== v) patch[k] = v;
  }
  return patch;
}

class CtfileDriver {
  /**
   * @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function,
   *          delay?: (ms: number) => Promise<void>, pool?: object, browser?: CloudBrowserUa}} [deps]
   */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.delay = deps.delay ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.browser = deps.browser ?? new CloudBrowserUa(deps.pool);
    /** @type {Map<string, {promise: Promise<{token: string, expires: number}>, token: string, expires: number}>} v4 令牌缓存（ctfile_web.dart:24） */
    this.webSessions = new Map();
    /** @type {Map<string, string>} 分享 access_pass 缓存（ctfile.dart:25） */
    this.shareAccess = new Map();
    /** @type {Map<string, CtfileCaptchaChallenge>} 分享验证 challenge（ctfile.dart:26） */
    this.shareChallenges = new Map();
  }

  meta() {
    return {
      id: 'ctfile',
      label: '城通网盘',
      version: '0.1.0',
      loginModes: ['web', 'password', 'token'],
      supportsShare: true,
      shareRequiresAccount: false,
      downloadRequiresAccount: false,
      probeable: false,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/ctfile.dart',
          'lib/data/providers/ctfile_web.dart',
          'lib/domain/ctfile_captcha.dart',
          'lib/domain/auth.dart（plausible/WebLoginTarget/LinkParser 的 ctfile 分支）',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[ctfile]）：采集 ctfile_session Cookie。 */
  webLogin() {
    return {
      url: 'https://my.ctfile.com/login',
      allowedHosts: ['my.ctfile.com', 'www.ctfile.com', 'rest.ctfile.com', 'api.ctfile.com'],
      capture: 'cookie',
      cookieDomains: ['https://my.ctfile.com', 'https://www.ctfile.com', 'https://rest.ctfile.com', 'https://api.ctfile.com'],
      clearCookieDomains: [],
      userAgent: DESKTOP_UA,
      desktopMode: true,
      readyWhen: { type: 'cookie_has', names: ['ctfile_session'] },
    };
  }

  // ───────── 凭据（auth.dart 的 ctfile 分支） ─────────

  plausible(raw) {
    const value = String(raw ?? '').trim();
    if (!value || CONTROL.test(value)) return false;
    return /^[A-Za-z0-9_-]{16,256}$/.test(value) || 'ctfile_session' in cookiePairs(value);
  }

  normalize(raw) {
    const value = String(raw ?? '')
      .trim()
      .replace(/^Cookie:/i, '')
      .trim();
    requireThat(this.plausible(value), '请粘贴城通网盘的 Session Token 或含 ctfile_session 的 Cookie；也可使用邮箱密码或网页登录');
    return value;
  }

  // ───────── 分享链接 ─────────

  /** f/d/s 路由（auth.dart:399-406）：只认真实分享路由。 */
  shareId(url) {
    let uri;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
    if (!isCtfileHost(uri.hostname)) return null;
    for (const part of parts(url).reverse()) {
      const match = /^\/(f|file|d|dir|s)\/([A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*)\/?$/.exec(part.pathname);
      if (match) return `${match[1]}/${match[2]}`;
    }
    return null;
  }

  /** LinkParser._ctfileCode：p/pwd/pass/passcode/password/accesscode/code + 片段。 */
  passcodeFromUrl(url) {
    const codeKeys = ['p', 'pwd', 'pass', 'passcode', 'password', 'accesscode', 'code'];
    const isCode = (value) => value && !['http', 'https'].includes(value.toLowerCase());
    for (const part of parts(url)) {
      for (const source of [part.search.replace(/^\?/, ''), part.hash.slice(1).replace(/^[^?]*\??/, '')]) {
        for (const field of source.split('&')) {
          const split = field.indexOf('=');
          if (split <= 0) continue;
          const key = field.slice(0, split).toLowerCase();
          if (!codeKeys.includes(key)) continue;
          const value = field.slice(split + 1).trim();
          if (/^[A-Za-z0-9]{1,12}$/.test(value) && isCode(value)) return value;
        }
      }
    }
    const fragment = new URL(url).hash.slice(1).trim();
    return /^[A-Za-z0-9]{1,12}$/.test(fragment) && isCode(fragment) ? fragment : '';
  }

  // ───────── 响应判定（ctfile.dart:36-65） ─────────

  /** @param {import('../core/http').HttpResult} response */
  checked(response) {
    if (response.status === 401) {
      throw new LoginRequired('城通登录已过期，请重新登录');
    }
    const data = response.json;
    const code = jInt(data, 'code', -1);
    const message = ifEmpty(ifEmpty(jStr(data, 'message'), jStr(data, 'msg')), jStr(jObj(data, 'file'), 'message'));
    if (code === 401) {
      throw new LoginRequired(ifEmpty(message, '城通登录已过期，请重新登录'));
    }
    if (code === 423) {
      const kind = ifEmpty(jStr(jObj(data, 'data'), 'error_type'), jStr(jObj(data, 'file'), 'error_type'));
      if (kind.startsWith('captcha_')) {
        throw new AppError('此城通分享需要安全验证，请重新解析分享链接');
      }
      throw new AppError(ifEmpty(message, '请输入正确的城通分享访问密码'));
    }
    requireThat(
      response.successful && code === 200,
      ifEmpty(message, code < 0 ? '城通响应缺少状态码，请稍后重试' : `城通请求失败（${code}）`),
    );
    return data;
  }

  /** @param {Record<string, any>|null} credential */
  sessionOf(credential) {
    if (credential == null) throw new LoginRequired('请先登录城通网盘');
    return this.normalize(credential.primary ?? '');
  }

  // ───────── v4 网页通道（ctfile_web.dart） ─────────

  static accepts(credential) {
    return (
      credential != null &&
      (String(credential.authType ?? '') === 'webCookie' || 'ctfile_session' in cookiePairs(String(credential.primary ?? '')))
    );
  }

  /** @param {import('../core/http').HttpResult} response */
  webChecked(response) {
    if (response.status === 401) {
      throw new LoginRequired('城通登录已过期，请重新登录');
    }
    const data = response.json;
    const code = jInt(data, 'code');
    const message = jStr(data, 'message');
    if (code === 401) {
      throw new LoginRequired(ifEmpty(message, '城通登录已过期，请重新登录'));
    }
    requireThat(response.successful && code === 200, ifEmpty(message, `城通请求失败（${code}）`));
    const nested = jObj(data, 'data');
    return { ...data, ...nested };
  }

  /** ctfile_session 换 v4 短令牌（ctfile_web.dart:51-72）。 */
  async webExchange(credential) {
    const headers = { 'User-Agent': DESKTOP_UA, Referer: 'https://my.ctfile.com/', 'Accept-Language': 'zh-CN' };
    const response = await this.browser.send(
      'ctfile',
      'POST',
      'https://api.ctfile.com/v4/user/auth/exchange-token',
      { ...headers, Cookie: String(credential.primary ?? '') },
      (address, sent) =>
        http.postJson(
          address,
          { rotate_token: false },
          sent,
          { followRedirects: true },
        ),
      { credential, read: false },
    ).then((r) => r.response);
    const data = this.webChecked(response);
    const token = jStr(data, 'token');
    const id = ifEmpty(jStr(data, 'userid'), jStr(jObj(data, 'user'), 'userid'));
    requireThat(token && id, '城通未返回有效登录信息，请重新登录');
    requireThat(!credential.userId || credential.userId === id, '城通登录身份已变化，请重新登录');
    return { token, expires: this.now() + Math.max(1, jInt(data, 'expires_in', 900) - 30) * 1000 };
  }

  /** 900s 缓存 + 单飞（ctfile_web.dart:74-89）。 */
  async webSession(credential) {
    const key = String(credential.primary ?? '');
    const pending = this.webSessions.get(key);
    if (pending) {
      const result = await pending.promise;
      if (this.now() < result.expires) return result;
      if (this.webSessions.get(key)?.promise === pending.promise) this.webSessions.delete(key);
    }
    if (this.webSessions.size >= 32) this.webSessions.delete(this.webSessions.keys().next().value);
    const promise = this.webExchange(credential);
    this.webSessions.set(key, { promise, token: '', expires: 0 });
    try {
      const session = await promise;
      this.webSessions.set(key, { promise, token: session.token, expires: session.expires });
      return session;
    } catch (e) {
      if (this.webSessions.get(key)?.promise === promise) this.webSessions.delete(key);
      throw e;
    }
  }

  /** @param {Record<string, any>} credential */
  async webRequest(credential, path, body, { read = true } = {}) {
    for (let attempt = 0; ; attempt++) {
      const session = await this.webSession(credential);
      const headers = { 'User-Agent': DESKTOP_UA, Referer: 'https://my.ctfile.com/', 'Accept-Language': 'zh-CN', Authorization: `Bearer ${session.token}` };
      const response = await this.browser.send(
        'ctfile',
        'POST',
        `https://api.ctfile.com/v4/${path}`,
        headers,
        (address, sent) =>
          read ? guarded(() => http.postJson(address, body, sent)) : http.postJson(address, body, sent),
        { credential, read },
      ).then((r) => r.response);
      try {
        return this.webChecked(response);
      } catch (e) {
        if (!(e instanceof LoginRequired) || attempt > 0) throw e;
        // 明确的鉴权拒绝允许换一次新令牌重试
        this.webSessions.delete(String(credential.primary ?? ''));
      }
    }
  }

  async webWorkspaces(credential) {
    const result = [];
    const seen = new Set();
    let start = 0;
    for (let page = 0; page < 1000; page++) {
      const data = await this.webRequest(credential, 'workspace/manage/list', { start, pagesize: 100 });
      requireThat(Array.isArray(data.workspaces), '城通未返回存储空间');
      const rows = objects(data.workspaces);
      requireThat(rows.length === data.workspaces.length, '城通存储空间列表异常');
      for (const row of rows) {
        requireThat(/^[1-9]\d*$/.test(jStr(row, 'id')) && !seen.has(jStr(row, 'id')), '城通存储空间列表异常');
        seen.add(jStr(row, 'id'));
        result.push(row);
      }
      if (!jBool(data, 'has_more')) return result;
      const next = jInt(data, 'next_start', start + rows.length);
      requireThat(rows.length > 0 && next > start, '城通存储空间分页未前进');
      start = next;
    }
    throw new AppError('城通存储空间过多，请稍后重试');
  }

  /** 网页 Cookie 账号校验（ctfile_web.dart:143-168）。 */
  async webAuthenticate(credential) {
    const profile = await this.webRequest(credential, 'user/profile/info', {});
    const spaces = await this.webWorkspaces(credential);
    const id = jStr(profile, 'userid');
    requireThat(id, '城通未返回账号标识，请重新登录');
    const owned = spaces.filter((s) => jStr(s, 'owner_id') === id);
    const account = {
      name: ifEmpty(
        ifEmpty(jStr(profile, 'nick_name'), ifEmpty(jStr(profile, 'display_name'), ifEmpty(jStr(profile, 'username'), '城通用户'))),
      ),
      used: owned.reduce((sum, row) => sum + jInt(row, 'space_used'), 0),
      total: owned.reduce((sum, row) => sum + jInt(row, 'space_quota'), 0),
    };
    return { credentials: { ...credential, userId: id, nickname: account.name, authType: 'webCookie' }, account };
  }

  async webSpaces(credential) {
    const rows = await this.webWorkspaces(credential);
    rows.sort((a, b) => {
      const order = (jBool(b, 'is_default') ? 1 : 0) - (jBool(a, 'is_default') ? 1 : 0);
      return order !== 0 ? order : jInt(a, 'is_private') - jInt(b, 'is_private');
    });
    requireThat(rows.length > 0, '城通账号暂无可访问的存储空间');
    return rows.map((row) => ({
      id: jStr(row, 'id'),
      name: ifEmpty(jStr(row, 'name'), jInt(row, 'is_private') === 1 ? '私有空间' : '公开空间'),
    }));
  }

  async webList(credential, parent) {
    const spaces = await this.webSpaces(credential);
    const workspace = spaces[0].id;
    const result = [];
    const seen = new Set();
    requireThat(/^d\d+$/.test(parent), '城通目录标识无效');
    for (let page = 0; page < 1000; page++) {
      const data = await this.webRequest(credential, 'file/browse/list', {
        workspace_id: workspace,
        folder_id: parent,
        start: result.length,
        pagesize: 100,
        orderby: 'old',
      });
      requireThat(Array.isArray(data.results), '城通文件列表响应不完整');
      const rows = objects(data.results);
      requireThat(rows.length === data.results.length, '城通文件列表响应不完整');
      for (const row of rows) {
        const id = ifEmpty(jStr(row, 'fid'), jStr(row, 'key'));
        requireThat(/^[fd][1-9]\d*$/.test(id) && jStr(row, 'name'), '城通文件列表缺少有效标识或名称');
        requireThat(!seen.has(id), '城通分页未前进，请刷新文件列表');
        seen.add(id);
        result.push({
          id,
          name: jStr(row, 'name'),
          displayName: null,
          isDirectory: id.startsWith('d'),
          size: jInt(row, 'size'),
          parentId: parent,
          token: '',
          modifiedAt: jStr(row, 'date'),
          thumbnailUrl: jStr(row, 'imgsrc'),
          hashType: null,
          hashValue: null,
        });
      }
      const total = jInt(data, 'totalNum', -1);
      if (rows.length === 0) {
        requireThat(total < 0 || result.length >= total, '城通目录分页不完整，请刷新');
        return result;
      }
      if (total >= 0 && result.length >= total) return result;
    }
    throw new AppError('城通目录过大，请分目录浏览');
  }

  async webDownload(credential, file) {
    const spaces = await this.webSpaces(credential);
    const data = await this.webRequest(credential, 'file/browse/fetch-url', { workspace_id: spaces[0].id, file_id: file.id });
    const url = checkedCloudUrl(jStr(data, 'download_url'), '城通未返回有效下载地址');
    return url;
  }

  // ───────── v1 REST（ctfile.dart:72-81、224-330） ─────────

  async api(path, body, { read = true } = {}) {
    const response = await this.browser.send(
      'ctfile',
      'POST',
      `${REST}/${path}`,
      HEADERS,
      (address, sent) => (read ? guarded(() => http.postJson(address, body, sent)) : http.postJson(address, body, sent)),
      { credential: { primary: body.session }, read },
    ).then((r) => r.response);
    return this.checked(response);
  }

  /** v1 账号校验（ctfile.dart:224-241）。 */
  async legacyAuthenticate(credential) {
    const session = this.sessionOf(credential);
    const profile = await this.api('user/info/profile', { session });
    requireThat(jStr(profile, 'userid'), '城通未返回账号标识，请重新登录');
    const quota = await this.api('user/info/quota', { session });
    const account = {
      name: ifEmpty(ifEmpty(jStr(profile, 'nick_name'), jStr(profile, 'username')), '城通用户'),
      used: jInt(quota, 'space_used'),
      total: jInt(quota, 'max_storage'),
    };
    return { credentials: { ...credential, userId: jStr(profile, 'userid'), nickname: account.name }, account };
  }

  async legacyList(credential, parent) {
    const session = this.sessionOf(credential);
    const result = [];
    const seen = new Set();
    for (let page = 0; page < 1000; page++) {
      const data = await this.api('public/file/list', {
        session,
        folder_id: `d${this.number(parent, 'd')}`,
        start: result.length,
        filter: 'all',
        orderby: 'old',
      });
      requireThat(Array.isArray(data.results), '城通文件列表响应不完整');
      const rows = objects(data.results);
      requireThat(rows.length === data.results.length, '城通文件列表响应不完整');
      if (rows.length === 0) return result;
      for (const row of rows) {
        const file = this.legacyFile(row, parent);
        requireThat(!seen.has(file.id), '城通分页未前进，请刷新文件列表');
        seen.add(file.id);
        result.push(file);
      }
    }
    throw new AppError('城通目录过大，请分目录浏览');
  }

  /** @param {Record<string, any>} row @param {string} parent */
  legacyFile(row, parent) {
    const id = jStr(row, 'key');
    requireThat(/^[fd]\d+$/.test(id), '城通文件列表缺少有效标识');
    requireThat(jStr(row, 'name'), '城通未返回文件名称');
    return {
      id,
      name: jStr(row, 'name'),
      displayName: null,
      isDirectory: id.startsWith('d'),
      size: jInt(row, 'size'),
      parentId: parent,
      token: '',
      modifiedAt: jStr(row, 'date'),
      thumbnailUrl: jStr(row, 'imgsrc'),
      hashType: null,
      hashValue: null,
    };
  }

  /** 'd123' → '123'（ctfile.dart:281-285）。 */
  number(id, prefix) {
    const value = String(id ?? '').startsWith(prefix) ? String(id).substring(1) : String(id ?? '');
    requireThat(/^\d+$/.test(value), '城通文件标识无效');
    return value;
  }

  // ───────── 公开分享（ctfile.dart:335-618） ─────────

  shareKey(link) {
    return `${this.shareId(link.url)}/${link.passcode ?? ''}`;
  }

  /**
   * 分享信息读取；需要 access_pass / 验证 proof 时先走 urlapi 资源验证
   * （ctfile.dart:335-427）。
   * @param {{url: string, shareId: string, passcode?: string}} link
   * @param {{parent?: string|null, proof?: CtfileCaptchaProof|null, accessPass?: string|null}} [options]
   */
  async shareInfo(link, { parent = null, proof = null, accessPass = null } = {}) {
    const id = link.shareId ?? this.shareId(link.url);
    requireThat(id, '无法识别城通分享链接');
    const [kind, targetId] = id.split('/');
    const category = kind[0];
    const query = new URL(link.url).searchParams;
    const subfolder = parent ?? query.get('d') ?? null;
    const key = this.shareKey(link);
    let verified = {};
    let grant = this.shareAccess.get(key) ?? accessPass ?? '';
    if (proof != null || grant) {
      if (proof != null) {
        const challenge = this.shareChallenges.get(key);
        requireThat(challenge !== undefined && proof.belongsTo(challenge), '城通分享验证码已变化，请重新解析验证');
        this.shareChallenges.delete(key);
      }
      const resourceQuery = {
        kind: category === 'f' ? 'file' : category === 'd' ? 'dir' : 'share',
        id: targetId,
        folder_id: subfolder === null ? '0' : this.number(subfolder, 'd'),
        fk: query.get('fk') ?? '',
        passcode: link.passcode ?? '',
        type_id: '0',
        ...(grant ? { access_pass: grant } : {}),
        ...(proof ? proof.fields : {}),
      };
      const resourceResponse = await this.browser.send(
        'ctfile',
        'GET',
        `https://urlapi.ctfile.com/api/v2/resource?${form(resourceQuery)}`,
        HEADERS,
        (address, sent) => http.get(address, sent, { followRedirects: true }),
        { credential: null, read: true },
      ).then((r) => r.response);
      const resourceRaw = resourceResponse.json;
      if (jInt(resourceRaw, 'code') === 423 && jStr(jObj(resourceRaw, 'data'), 'error_type').startsWith('captcha_')) {
        this.shareAccess.delete(key);
        this.shareVerification(key, jObj(resourceRaw, 'data'));
      }
      const resourceData = jObj(this.checked(resourceResponse), 'data');
      verified = jObj(resourceData, 'file');
      requireThat(Object.keys(verified).length > 0, '城通分享验证响应不完整');
      grant = ifEmpty(jStr(resourceData, 'access_pass'), grant);
      requireThat(grant, '城通未返回分享验证凭据，请重新验证');
      if (this.shareAccess.size >= 64) this.shareAccess.delete(this.shareAccess.keys().next().value);
      this.shareAccess.set(key, grant);
    }
    const params = {
      path: kind,
      [category]: targetId,
      passcode: link.passcode ?? '',
      url: link.url,
      ...(grant ? { access_pass: grant } : {}),
      ...(category !== 'f' && subfolder !== null ? { folder_id: this.number(subfolder, 'd') } : {}),
      ...(category !== 'f' && query.has('fk') ? { fk: query.get('fk') } : {}),
    };
    const endpoint = category === 'f' ? 'getfile.php' : category === 'd' ? 'getdir.php' : 'getshare.php';
    const response = await this.browser.send(
      'ctfile',
      'GET',
      `${WEB_API}/${endpoint}?${form(params)}`,
      HEADERS,
      (address, sent) => http.get(address, sent, { followRedirects: true }),
      { credential: null, read: true },
    ).then((r) => r.response);
    const raw = response.json;
    if (jInt(raw, 'code') === 423 && jStr(jObj(raw, 'file'), 'error_type').startsWith('captcha_')) {
      this.shareAccess.delete(key);
      this.shareVerification(key, jObj(raw, 'file'));
    }
    const data = this.checked(response);
    requireThat(data.file && typeof data.file === 'object' && !Array.isArray(data.file), '城通分享响应不完整');
    return {
      ...jObj(data, 'file'),
      ...(grant ? { access_pass: grant } : {}),
      ...(jInt(verified, 'file_size_bytes') > 0 ? { file_size_bytes: jInt(verified, 'file_size_bytes') } : {}),
    };
  }

  /** 分享安全验证：只支持 altcha / turnstile 托管页（ctfile.dart:429-445）。 */
  shareVerification(key, info) {
    const type = jStr(info, 'captcha_type');
    requireThat(['altcha', 'turnstile'].includes(type), '城通分享验证方式暂不支持，请在官网打开此链接');
    const challenge = new CtfileCaptchaChallenge(type, {
      share: true,
      imageHeaders: HEADERS,
      message: '此城通分享需要安全验证，完成后将继续解析',
    });
    if (this.shareChallenges.size >= 64) this.shareChallenges.delete(this.shareChallenges.keys().next().value);
    this.shareChallenges.set(key, challenge);
    throw new NeedWeb(
      {
        url: challenge.url,
        allowedHosts: ['h5.ctfile.com'],
        capture: 'script',
        script: challenge.pollScript,
        scriptIntervalMs: 500,
        userAgent: DESKTOP_UA,
        desktopMode: true,
        clearCookieDomains: [],
        ctfileChallenge: { type: challenge.type, share: true, message: challenge.message },
      },
      challenge.message,
    );
  }

  /** @param {Record<string, any>} info @param {string} parent @param {string} [token] */
  sharedFile(info, parent, token = '') {
    const id = `f${this.number(jStr(info, 'file_id'), 'f')}`;
    const name = ifEmpty(jStr(info, 'file_name'), jStr(info, 'name'));
    requireThat(name, '城通未返回文件名称');
    return {
      id,
      name,
      displayName: null,
      isDirectory: false,
      size: jInt(info, 'file_size_bytes', jInt(info, 'file_size', jInt(info, 'size'))),
      parentId: parent,
      token,
      modifiedAt: jStr(info, 'file_time'),
      thumbnailUrl: '',
      hashType: null,
      hashValue: null,
    };
  }

  /**
   * 壳回传的托管验证结果 → proof（对应 wenxi openShare(proof:) 的入参）。
   * @param {string} key 分享键
   * @param {any} webResult input.webResult：{value: 轮询脚本返回的 JSON 串}
   */
  shareProof(key, webResult) {
    if (!webResult || typeof webResult.value !== 'string' || !webResult.value.trim()) return null;
    let message = null;
    try {
      message = JSON.parse(webResult.value);
    } catch {
      message = null;
    }
    const challenge = this.shareChallenges.get(key);
    requireThat(challenge !== undefined, '城通分享验证已过期，请重新解析');
    const proof = challenge.proofFromMessage(message);
    requireThat(proof !== null, '城通安全验证未完成，请重新验证');
    return proof;
  }

  /** @param {{url: string, password?: string, auth?: Record<string, any>|null, webResult?: any}} params */
  async shareResolve({ url, password = '', auth = null, webResult = null }) {
    const shareId = this.shareId(url);
    requireThat(shareId, '无法识别城通分享链接');
    const link = { url, shareId, passcode: password || this.passcodeFromUrl(url) || undefined };
    const info = await this.shareInfo(link, { proof: this.shareProof(this.shareKey(link), webResult) });
    const single = shareId.startsWith('f');
    const root = single ? 'd0' : `d${this.number(ifEmpty(jStr(info, 'folder_id'), '0'), 'd')}`;
    const share = {
      mode: 'share',
      title: ifEmpty(ifEmpty(jStr(info, 'file_name'), jStr(info, 'folder_name')), '城通分享'),
      rootId: root,
      sourceLink: link,
      metadata: {
        single: `${single}`,
        info: JSON.stringify(info),
        ...(jStr(info, 'access_pass') ? { ctfileAccessPass: jStr(info, 'access_pass') } : {}),
      },
    };
    const files = single
      ? [this.sharedFile(info, root, link.url)]
      : await this.shareList({ share, parent: root });
    return { share, files, authPatch: {} };
  }

  /** 分享目录：aaData 是 HTML 表格（ctfile.dart:502-618）。 */
  async shareList({ share, parent = '' }) {
    const link = share.sourceLink;
    requireThat(link && this.shareId(link.url) === link.shareId, '原分享链接缺失，请重新解析');
    if (String(share.metadata?.single) === 'true') {
      requireThat(parent === share.rootId, '文件不属于此分享目录');
      return [this.sharedFile(JSON.parse(String(share.metadata.info ?? '{}')), parent, link.url)];
    }
    const info = JSON.parse(String(share.metadata?.info ?? '{}'));
    const source = new URL(ifEmpty(jStr(info, 'url'), link.url), WEB_API);
    requireThat(
      source.protocol === 'https:' && source.hostname === 'webapi.ctfile.com' && source.pathname && source.pathname !== '/',
      '城通未返回有效目录地址',
    );
    const result = [];
    const seen = new Set();
    for (let page = 0; page < 1000; page++) {
      const listQuery = `${source.toString()}${source.search ? '&' : '?'}${form({
        folder_id: this.number(parent, 'd'),
        iDisplayStart: result.length,
        iDisplayLength: 100,
        sEcho: page + 1,
      })}`;
      const response = await this.browser.send(
        'ctfile',
        'GET',
        listQuery,
        HEADERS,
        (address, sent) => http.get(address, sent, { followRedirects: true }),
        { credential: null, read: true },
      ).then((r) => r.response);
      const data = response.json;
      requireThat(
        response.successful && (data.code === undefined || data.code === null || jInt(data, 'code') === 200),
        ifEmpty(jStr(data, 'message'), '城通目录读取失败'),
      );
      const rows = data.aaData ?? data.data;
      requireThat(Array.isArray(rows), '城通分享目录格式异常');
      if (rows.length === 0) return result;
      for (const raw of rows) {
        requireThat(Array.isArray(raw) && raw.length >= 2, '城通目录条目不完整');
        const parsed = this.parseShareRow(raw.map((cell) => `${cell}`).join(' '), link.url);
        requireThat(!seen.has(parsed.id), '城通分享分页未前进，请重新解析');
        seen.add(parsed.id);
        result.push({
          id: parsed.id,
          name: parsed.name,
          displayName: null,
          isDirectory: parsed.directory,
          size: 0,
          parentId: parent,
          token: parsed.url,
          modifiedAt: '',
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        });
      }
      const total = jInt(data, 'iTotalDisplayRecords', jInt(data, 'recordsFiltered', -1));
      if (total >= 0 && result.length >= total) return result;
    }
    throw new AppError('城通分享目录过大，请分目录浏览');
  }

  /** aaData 行解析：锚点 href 或 load_subdir 调用（ctfile.dart:546-600）。 */
  parseShareRow(html, linkUrl) {
    const attr = (attrs, name) => {
      const m = new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i').exec(attrs);
      return m ? (m[2] ?? m[3] ?? '') : null;
    };
    let anchor = null;
    for (const m of html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)) {
      const href = attr(m[1], 'href');
      if (!href) continue;
      let u = null;
      try {
        u = new URL(href, linkUrl);
      } catch {
        u = null;
      }
      if (!u || !['http:', 'https:'].includes(u.protocol)) continue;
      if (!isCtfileHost(u.hostname) || this.shareId(u.toString()) === null) continue;
      anchor = { attrs: m[1], inner: m[2], href: u.toString() };
      break;
    }
    const inputMatch = /<input\b[^>]*\bvalue\s*=\s*("([^"]*)"|'([^']*)')/i.exec(html);
    const inputId = inputMatch ? (inputMatch[2] ?? inputMatch[3] ?? '') : '';
    if (anchor) {
      const shareId = this.shareId(anchor.href);
      const directory = shareId.startsWith('d') || shareId.startsWith('s');
      const prefix = directory ? 'd' : 'f';
      const segments = shareId.split('/').pop().split('-');
      const id = new RegExp(`^${prefix}[1-9]\\d*$`).test(inputId)
        ? inputId
        : `${prefix}${this.number(segments.length >= 2 ? segments[1] : segments[0], prefix)}`;
      const name = ifEmpty(attr(anchor.attrs, 'title'), unescapeDisplayName(anchor.inner.replace(/<[^>]*>/g, ' ').trim()));
      requireThat(name, '城通目录缺少文件名称');
      return { id, name, directory, url: anchor.href };
    }
    // 只解析已知的 load_subdir 导航调用，绝不执行返回的 JS
    const call = /^\s*load_subdir\(\s*(\d+)\s*,\s*['"]([a-zA-Z0-9]+)['"]\s*\)\s*;?\s*$/;
    let match = null;
    let onclick = null;
    let anchorInner = '';
    for (const m of html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)) {
      const value = attr(m[1], 'onclick');
      if (value === null) continue;
      const c = call.exec(value);
      if (c) {
        match = c;
        onclick = m[1];
        anchorInner = m[2];
        break;
      }
    }
    requireThat(match !== null, '城通目录缺少文件链接');
    const id = `d${match[1]}`;
    requireThat(!inputId || inputId === id, '城通子目录标识不一致');
    const original = new URL(linkUrl);
    const merged = new URL(original.toString());
    for (const [k, v] of new URLSearchParams(form({ d: match[1], fk: match[2] }))) merged.searchParams.set(k, v);
    // 名称 = 锚点 title 属性 → 锚点内部文本（wenxi ctfile.dart:597-599；
    // 不能取整行文本——aaData 同行其它单元格会混入）
    const name = ifEmpty(attr(onclick ?? '', 'title'), unescapeDisplayName(anchorInner.replace(/<[^>]*>/g, ' ').trim()));
    return { id, name, directory: true, url: merged.toString() };
  }

  // ───────── 取链（ctfile.dart:620-699） ─────────

  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    const original = share.sourceLink;
    requireThat(original && this.shareId(original.url) === original.shareId, '原分享链接缺失，请重新解析');
    const link = !file.token
      ? original
      : {
          url: file.token,
          shareId: this.shareId(file.token),
          passcode: this.passcodeFromUrl(file.token) || original.passcode,
        };
    requireThat(link.shareId, '城通分享链接无效');
    const accessPass = share.metadata?.ctfileAccessPass ? String(share.metadata.ctfileAccessPass) : null;
    const info = await this.shareInfo(link, { accessPass });
    const fresh = this.sharedFile(info, file.parentId ?? '');
    requireThat(fresh.id === file.id && (file.size <= 0 || fresh.size === file.size), '城通返回的文件与所选文件不一致，请重新解析');
    const expectedSize = fresh.size;
    const wait = jInt(info, 'wait_seconds');
    requireThat(wait >= 0 && wait <= 300, '城通要求等待较长时间，请稍后重试');
    if (wait > 0) await this.delay(wait * 1000);
    requireThat(jStr(info, 'file_chk') && jStr(info, 'userid'), '城通未返回下载凭据');
    const data = this.checked(
      await this.browser.send(
        'ctfile',
        'GET',
        `${WEB_API}/get_down_url.php?${form({
          uid: jStr(info, 'userid'),
          fid: this.number(file.id, 'f'),
          file_chk: jStr(info, 'file_chk'),
          start_time: jInt(info, 'start_time'),
          wait_seconds: wait,
        })}`,
        HEADERS,
        (address, sent) => http.get(address, sent, { followRedirects: true }),
        { credential: null, read: true },
      ).then((r) => r.response),
    );
    requireThat(
      expectedSize <= 0 || jInt(data, 'file_size', expectedSize) === expectedSize,
      '城通下载响应的文件大小不一致',
    );
    const size = jInt(data, 'file_size', expectedSize);
    requireThat(size > 0, '城通未返回原文件大小，请稍后重试');
    const address = checkedCloudUrl(ifEmpty(jStr(data, 'download_url'), jStr(data, 'downurl')), '城通未返回有效下载地址');
    return {
      url: address,
      headers: HEADERS,
      fileName: file.name,
      expectedSize: size,
      checksumType: null,
      checksumValue: null,
      guestDownload: true,
      expiresAt: null,
      cleanupToken: null,
      authPatch: {},
    };
  }

  async personalList({ parent = 'd0', auth }) {
    if (auth == null) throw new LoginRequired('请先登录城通网盘');
    if (CtfileDriver.accepts(auth)) {
      return { files: await this.webList(auth, parent), authPatch: {} };
    }
    return { files: await this.legacyList(auth, parent), authPatch: {} };
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    if (auth == null) throw new LoginRequired('请先登录城通网盘');
    let address;
    let expectedSize = file.size ?? 0;
    if (CtfileDriver.accepts(auth)) {
      address = await this.webDownload(auth, file);
    } else {
      const data = await this.api('public/file/fetch_url', { session: this.sessionOf(auth), file_id: this.number(file.id, 'f') });
      address = checkedCloudUrl(ifEmpty(jStr(data, 'download_url'), jStr(data, 'downurl')), '城通未返回有效下载地址');
    }
    return {
      url: address,
      headers: HEADERS,
      fileName: file.name,
      expectedSize,
      checksumType: null,
      checksumValue: null,
      guestDownload: false,
      expiresAt: null,
      cleanupToken: null,
      authPatch: {},
    };
  }

  // ───────── 账号 ─────────

  async authenticate(credential) {
    if (CtfileDriver.accepts(credential)) return this.webAuthenticate(credential);
    return this.legacyAuthenticate(credential);
  }

  async probe({ auth }) {
    const result = await this.authenticate(auth ?? {});
    return { ok: true, account: result.account, authPatch: changedKeys(auth, result.credentials) };
  }

  async check() {
    return 'unsupported';
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录城通网盘', web: this.webLogin() };
      case 'token':
        return this.done({ primary: this.normalize(input.raw ?? '') });
      case 'password': {
        data.email = String(input.username ?? '').trim();
        data.password = String(input.password ?? '');
        requireThat(data.email.includes('@') && data.password, '请输入注册邮箱和密码');
        data.jar = new LoginCookieJar(['ctfile.com', 'rest.ctfile.com'], () => new Date(this.now()));
        data.captchaType = 'image';
        data.attempts = 0;
        data.proof = null;
        data.challenge = null;
        data.imageId = '';
        try {
          const response = await this.loginGet(`${CtfileCaptchaChallenge.restOrigin}/p8/public/captcha/type?lang=zh-hans`, data);
          const config = this.checked(response);
          data.captchaType = ifEmpty(jStr(config, 'captcha_type'), data.captchaType);
          if (jBool(config, 'always_required')) {
            return await this.captchaStep(data, '请完成城通安全验证');
          }
        } catch (e) {
          // wenxi ctfile.dart:119-130：预检 AppException 全部吞掉继续登录
          //（含 401/登录失效——登录响应自会给出真实错误）；需壳采集（NeedWeb）的仍上抛
          if (!(e instanceof AppError) || e instanceof NeedWeb) throw e;
          // 老服务没有预检：推迟到登录响应里的显式验证码要求
        }
        return this.submitLogin(data);
      }
      default:
        throw new AppError(`城通网盘不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (data.mode !== 'password') {
      if (data.mode === 'web') {
        const raw = input?.webResult?.cookies ?? '';
        if (typeof raw !== 'string' || !this.plausible(raw)) {
          return { kind: 'web', message: '请在网页中登录城通网盘', web: this.webLogin() };
        }
        return this.done({ primary: this.normalize(raw), authType: 'webCookie' });
      }
      throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
    if (data.awaiting === 'captcha') {
      const proof = data.challenge.imageProof(data.imageId, String(input.captcha ?? ''));
      return this.submitLogin(data, proof);
    }
    if (data.awaiting === 'web') {
      let message = null;
      try {
        message = JSON.parse(String(input?.webResult?.value ?? ''));
      } catch {
        message = null;
      }
      const proof = data.challenge.proofFromMessage(message);
      requireThat(proof !== null, '城通安全验证未完成，请重新验证');
      return this.submitLogin(data, proof);
    }
    throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
  }

  /** 验证码步骤：图片验证码转 data URL，托管验证走 web step。 */
  async captchaStep(data, message) {
    data.awaiting = data.captchaType === 'image' ? 'captcha' : 'web';
    const challenge = new CtfileCaptchaChallenge(data.captchaType, { message, imageHeaders: this.loginHeaders(data) });
    data.challenge = challenge;
    if (challenge.isImage) {
      data.imageId = newId().replaceAll('-', '');
      const cookieUri = new URL(`${CtfileCaptchaChallenge.restOrigin}/p8/public/login/login`);
      const cookie = data.jar.header(cookieUri);
      // 核心传输层只产文本，验证码图片由壳按 imageHeaders 拉取（会话 Cookie 在其中）
      return {
        kind: 'captcha',
        image: challenge.imageUrl(data.imageId),
        message,
        expiresAt: this.now() + 600000,
        imageHeaders: { ...challenge.imageHeaders, ...(cookie ? { Cookie: cookie } : {}) },
      };
    }
    return {
      kind: 'web',
      message,
      web: {
        url: challenge.url,
        allowedHosts: ['h5.ctfile.com'],
        capture: 'script',
        script: challenge.pollScript,
        scriptIntervalMs: 500,
        userAgent: DESKTOP_UA,
        desktopMode: true,
        clearCookieDomains: [],
      },
    };
  }

  loginHeaders(data) {
    return { ...HEADERS, 'Accept-Language': 'zh-CN', ...(data.jar ? { Cookie: data.jar.header(new URL(`${CtfileCaptchaChallenge.restOrigin}/p8/public/login/login`)) } : {}) };
  }

  async loginGet(url, data) {
    const headers = { ...HEADERS, 'Accept-Language': 'zh-CN' };
    const cookie = data.jar.header(new URL(url));
    if (cookie) headers.Cookie = cookie;
    const { response } = await this.browser.send('ctfile', 'GET', url, headers, (address, sent) => http.get(address, sent), {
      credential: null,
      read: true,
    });
    if (data.jar) data.jar.absorb(new URL(url), response);
    return response;
  }

  /** 登录提交与错误映射（ctfile.dart:136-198、200-222）。 */
  async submitLogin(data, proof = null) {
    requireThat(data.attempts < 3, '城通安全验证未完成，请重新登录');
    data.attempts += 1;
    if (proof) data.proof = proof;
    const uri = new URL(`${CtfileCaptchaChallenge.restOrigin}/p8/public/login/login?lang=zh-hans`);
    const headers = { ...HEADERS, 'Accept-Language': 'zh-CN', Cookie: data.jar.header(uri) };
    const response = await this.browser.send(
      'ctfile',
      'POST',
      uri.toString(),
      headers,
      (address, sent) => http.postJson(address, {
        email: data.email,
        password: data.password,
        ref: '/',
        country: 'CN',
        ...(data.proof ? data.proof.fields : {}),
      }, sent),
      { credential: null, read: false },
    ).then((r) => r.response);
    data.jar.absorb(uri, response);
    const result = response.json;
    if (!response.successful || jInt(result, 'code') !== 200) {
      const errorCode = jStr(result, 'error_code');
      const needsCaptcha =
        ['LOGIN_CAPTCHA_REQUIRED', 'LOGIN_CAPTCHA_WRONG', 'LOGIN_CAPTCHA_TIMEOUT'].includes(errorCode) ||
        ((!errorCode || errorCode === 'LOGIN_FAILED') && jBool(result, 'require_captcha'));
      const message = this.passwordError(result, response.status);
      if (needsCaptcha && data.attempts < 3) {
        data.captchaType = ifEmpty(jStr(result, 'captcha_type'), data.captchaType);
        return this.captchaStep(data, message);
      }
      throw new AppError(message);
    }
    // wenxi ctfile.dart:172-177 读 /v4 路径的 cookie（path 限定）
    const cookie = data.jar.header(new URL('https://api.ctfile.com/v4/user/auth/exchange-token'));
    if ('ctfile_session' in cookiePairs(cookie)) {
      return this.done({ primary: cookie, authType: 'webCookie' });
    }
    const tokenValue = jStr(result, 'token').trim();
    requireThat(tokenValue, '城通登录服务未返回登录信息');
    return this.done({ primary: this.normalize(tokenValue) });
  }

  passwordError(data, status) {
    switch (jStr(data, 'error_code')) {
      case 'LOGIN_CAPTCHA_REQUIRED':
        return '城通需要安全验证，请完成验证后继续登录';
      case 'LOGIN_CAPTCHA_WRONG':
        return '城通验证码错误，请重新验证';
      case 'LOGIN_CAPTCHA_TIMEOUT':
        return '城通验证码已过期，请重新验证';
      case 'LOGIN_PASSWORD_WRONG':
        return '城通邮箱或密码错误，请检查后重试';
      case 'LOGIN_ACCOUNT_NOT_EXIST':
        return '城通账号不存在或异常，请检查注册邮箱';
      case 'LOGIN_ACCOUNT_LOCKED':
        return '城通账号存在安全限制，请在官网确认账号状态';
      case 'LOGIN_ACCOUNT_CLOSED':
        return '城通账号已被关闭，请联系城通客服';
      case 'LOGIN_PASSWORD_LENGTH':
        return '城通密码长度应为 6 至 30 个字符';
      case 'LOGIN_REQUIRE_QRSCAN':
        return '城通要求使用官方客户端扫码登录，请登录官网后导入 Session Token';
      case 'LOGIN_NO_PASSWORD':
      case 'LOGIN_PASSWORD_NOT_SET':
      case 'LOGIN_PASSWORD_SETUP_REQUIRED':
        return '城通账号尚未设置登录密码，请先在官网设置密码';
      case 'RATE_LIMIT':
        return '城通登录请求过于频繁，请稍后重试';
      default:
        return jBool(data, 'require_captcha')
          ? '城通需要安全验证，请完成验证后继续登录'
          : jStr(data, 'message') && jStr(data, 'message') !== 'Login failed'
            ? jStr(data, 'message')
            : `城通登录失败，请稍后重试（HTTP ${status}）`;
    }
  }

  async done(credentials) {
    const result = await this.authenticate(this.browser.bindCredential('ctfile', credentials));
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }
}

module.exports = { CtfileDriver, CtfileCaptchaChallenge, CtfileCaptchaProof };
