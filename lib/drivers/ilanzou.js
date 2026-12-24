'use strict';
// 蓝奏云优享版驱动（仅个人盘，不支持分享解析）。逐段移植自 wenxi（z7786/wenxi，commit
// 97d6a05）lib/data/providers/ilanzou.dart（ILanzouConnector）：
//   AES-128-ECB-PKCS7（key 'lanZouY-disk-app'，小写 hex）；URL 参数组 _url；
//   /unproved/getUuid → /unproved/login；401/403/code -1/-2 用密码重登；
//   取链 /unproved/file/redirect（30x Location 或 JSON url）。
// 网页登录目标与 localStorage 解析来自 lib/domain/auth.dart 的 WebLoginTarget.targets[ilanzou]；
// appToken/uuid 归一来自 lib/domain/web_tokens.dart 的 _ilanzouFields（core/web_tokens.js）。
// 无状态化（唯一偏差）：CredentialStore 换成「壳带 auth、回 authPatch」。请求经
// CloudBrowserUa.send（apis.ilanzou.com 的 devModel/devVersion 随池 UA 同步，见 ua_pool.js）。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, objects, ifEmpty } = require('../core/json');
const http = require('../core/http');
const { TokenSessions, checkedCloudUrl } = require('../core/token_session');
const webTokens = require('../core/web_tokens');
const { CloudBrowserUa } = require('../core/ua_pool');
const { aesEcb } = require('../core/crypto');
const { LoginCookieJar } = require('../core/cookie_jar');
const { parts } = require('../core/links');

const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const API = 'https://apis.ilanzou.com';
const WEB = 'https://www.ilanzou.com';
const ECB_KEY = 'lanZouY-disk-app';

/** AES-128-ECB + PKCS7 → 小写 hex（ilanzou.dart:30-44）。 */
function encrypt(value) {
  return Buffer.from(aesEcb(true, Buffer.from(String(value), 'utf8'), Buffer.from(ECB_KEY, 'utf8'))).toString('hex');
}

/** appToken 里的 ':' 保持字面量（ilanzou.dart:46-47）。 */
function tokenQueryValue(value) {
  return encodeURIComponent(String(value)).replaceAll('%3A', ':');
}

/** 网页登录后读取 appToken/uuid 的注入脚本（WebLoginTarget.readStorageScript 的 ilanzou 分支）。 */
const READ_STORAGE_SCRIPT = `(() => {
  // 只有拿到 appToken（已登录）才返回非空：游客也有 uuid，壳把「脚本非空」当采集
  // 完成，未登录就返回会把页面提前关掉
  let common = {};
  for (const key of ['disk-pc-vuex', 'vuex', 'disk-vuex']) {
    try {
      const stored = JSON.parse(localStorage.getItem(key) || '{}').common || {};
      if (stored.appToken) { common = stored; break; }
      if (stored.uuid) common = stored;
    } catch (_) {}
  }
  try {
    const raw = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith('appToken='));
    const appToken = common.appToken || (raw && decodeURIComponent(raw.slice(9))) || '';
    return appToken ? JSON.stringify({appToken, uuid: common.uuid || ''}) : '';
  } catch (_) { return common.appToken ? JSON.stringify({appToken: common.appToken, uuid: common.uuid || ''}) : ''; }
})()`;

/** 新旧凭据的差异（只回变化的键）。 */
function changedKeys(before, after) {
  const patch = {};
  for (const [k, v] of Object.entries(after ?? {})) {
    if (before?.[k] !== v) patch[k] = v;
  }
  return patch;
}

class ILanzouDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function, pool?: object, browser?: CloudBrowserUa}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.browser = deps.browser ?? new CloudBrowserUa(deps.pool);
    this.sessions = new TokenSessions({ key: 'ilanzou', shortName: '蓝奏优享' }, { now: this.now });
  }

  meta() {
    return {
      id: 'ilanzou',
      label: '蓝奏云优享版',
      version: '0.1.0',
      loginModes: ['web', 'password', 'token'],
      supportsShare: false,
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: false,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/ilanzou.dart',
          'lib/domain/auth.dart（WebLoginTarget/LinkParser 的 ilanzou 分支）',
          'lib/domain/web_tokens.dart（_ilanzouFields → core/web_tokens.js）',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[ilanzou]）：读 localStorage 的 disk-pc-vuex。 */
  webLogin() {
    return {
      url: `${WEB}/#/login`,
      allowedHosts: ['www.ilanzou.com', 'apis.ilanzou.com'],
      capture: 'script',
      script: READ_STORAGE_SCRIPT,
      scriptIntervalMs: 500,
      storageOrigins: ['https://www.ilanzou.com', 'https://ilanzou.com'],
      cookieDomains: ['https://www.ilanzou.com', 'https://apis.ilanzou.com'],
      userAgent: DESKTOP_UA,
      desktopMode: true,
      clearCookieDomains: [],
    };
  }

  // ───────── 凭据（web_tokens.dart 的 ilanzou 分支，经 core/web_tokens.js） ─────────

  fieldsFrom(raw) {
    return webTokens.fields('ilanzou', String(raw ?? '').trim());
  }

  plausible(raw) {
    return Object.keys(this.fieldsFrom(raw)).length > 0;
  }

  normalize(raw) {
    const fields = this.fieldsFrom(raw);
    requireThat(Object.keys(fields).length > 0, '请粘贴蓝奏云优享版的 appToken，或包含 appToken 和 uuid 的 JSON');
    return fields.primary;
  }

  // ───────── 分享链接 ─────────

  /** /s/<id>（auth.dart:568）；优享不支持分享解析，这里只做识别。 */
  shareId(url) {
    let uri;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    if (host !== 'ilanzou.com' && !host.endsWith('.ilanzou.com')) return null;
    for (const part of parts(url)) {
      const value = new RegExp('/s/([A-Za-z0-9_-]+)(?=/|$)').exec(part.pathname)?.[1];
      if (value !== undefined) return value;
    }
    return null;
  }

  // ───────── 协议（ilanzou.dart:49-121） ─────────

  /**
   * 接口 URL 参数组：uuid/devType/devCode/devModel/devVersion/appVersion/timestamp/appToken/extra。
   * @param {string} path @param {string} uuid @param {string} token
   * @param {{extra?: Record<string, any>, timestamp?: number}} [options]
   */
  url(path, uuid, token, { extra = {}, timestamp } = {}) {
    const values = {
      uuid,
      devType: 6,
      devCode: uuid,
      devModel: 'chrome',
      devVersion: '125',
      appVersion: '',
      timestamp: encrypt(`${timestamp ?? this.now()}`),
      ...(token ? { appToken: token } : {}),
      ...(path !== '/unproved/file/redirect' ? { extra: 2 } : {}),
      ...extra,
    };
    const search = Object.entries(values)
      .map(([key, value]) => `${encodeURIComponent(key)}=${key === 'appToken' ? tokenQueryValue(value) : encodeURIComponent(String(value))}`)
      .join('&');
    return `${API}${path}?${search}`;
  }

  get headers() {
    return {
      'User-Agent': DESKTOP_UA,
      Origin: WEB,
      Referer: `${WEB}/`,
      'Accept-Language': 'zh-CN',
    };
  }

  /** 每次一个独立 cookie 罐；409 + HTML 重试一次（ilanzou.dart:78-106）。 */
  async request(method, url, { body } = {}) {
    const uri = new URL(url);
    const jar = new LoginCookieJar(['ilanzou.com', 'www.ilanzou.com', 'apis.ilanzou.com'], () => new Date(this.now()));
    for (let attempt = 0; attempt < 2; attempt++) {
      const cookies = jar.header(uri);
      const { response } = await this.browser.send(
        'ilanzou',
        method,
        url,
        { ...this.headers, ...(cookies ? { Cookie: cookies } : {}) },
        (address, sent) =>
          http.request(method, address, {
            body: body === undefined ? undefined : JSON.stringify(body),
            headers: sent,
            contentType: body === undefined ? undefined : 'application/json; charset=utf-8',
            followRedirects: false,
          }),
        { credential: null, read: true },
      );
      jar.absorb(uri, response);
      if (response.status === 409 && response.header('content-type').includes('text/html')) {
        if (attempt === 0) continue;
        throw new AppError('蓝奏优享的访问验证未通过，请稍后重试或使用网页登录');
      }
      return response;
    }
    throw new AppError('蓝奏优享请求失败，请稍后重试');
  }

  /** @param {import('../core/http').HttpResult} response */
  checked(response) {
    if (response.status === 401 || response.status === 403) {
      throw new LoginRequired('蓝奏优享登录已过期，请重新登录');
    }
    const data = response.json;
    if ([-1, -2].includes(jInt(data, 'code')) || response.status === 401) {
      throw new LoginRequired('蓝奏优享登录已过期，请重新登录');
    }
    requireThat(
      response.successful && jInt(data, 'code') === 200,
      `蓝奏优享请求失败（${ifEmpty(jStr(data, 'code'), String(response.status))}），请检查登录信息或稍后重试`,
    );
    return data;
  }

  async uuid() {
    const data = this.checked(await this.request('GET', this.url('/unproved/getUuid', '', '')));
    const value = jStr(data, 'uuid');
    requireThat(/^[A-Za-z0-9_-]{8,128}$/.test(value), '蓝奏优享未返回有效设备标识');
    return value;
  }

  /** @returns {Promise<string>} appToken */
  async login(username, password, uuid) {
    const data = this.checked(await this.request('POST', this.url('/unproved/login', uuid, ''), { body: { loginName: username, loginPwd: password } }));
    const token = jStr(jObj(data, 'data'), 'appToken');
    requireThat(webTokens.validILanzouToken(token), '蓝奏优享未返回登录凭据，请切换网页登录');
    return token;
  }

  /** 账号密码登录（ilanzou.dart:145-161）。 */
  async passwordLogin(username, password) {
    username = String(username ?? '').trim();
    requireThat(username && password, '请输入蓝奏优享账号和密码');
    requireThat(username.length <= 254 && password.length <= 256, '账号或密码过长');
    const uuid = await this.uuid();
    const token = await this.login(username, password, uuid);
    return { primary: token, accessToken: token, uuid, username, password, authType: 'passwordToken' };
  }

  /** @param {Record<string, any>} credential @param {{candidate?: boolean}} [options] */
  async openSession(credential, { candidate = false } = {}) {
    const session = this.sessions.open(credential ?? {}, { candidate });
    if (!session.field('uuid')) {
      await this.sessions.update(session, { uuid: await this.uuid() });
    }
    return session;
  }

  /** 凭密码重登（ilanzou.dart:181-200）：token 已被并发刷新换掉时跳过。 */
  async renew(session, rejected) {
    if (session.access !== rejected && session.access) return;
    if (!session.field('username') || !session.field('password')) {
      throw new LoginRequired('蓝奏优享登录已过期，请重新登录');
    }
    const token = await this.login(session.field('username'), session.field('password'), session.field('uuid'));
    this.sessions.update(session, { primary: token, accessToken: token });
  }

  /** @param {TokenSession} session */
  async call(session, path, { body, extra = {} } = {}) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const token = session.access;
      const response = await this.request(body === undefined ? 'GET' : 'POST', this.url(`/proved${path}`, session.field('uuid'), token, { extra }), { body });
      try {
        return this.checked(response);
      } catch (e) {
        if (!(e instanceof LoginRequired) || attempt !== 0) throw e;
        await this.renew(session, token);
      }
    }
    throw new LoginRequired('蓝奏优享登录已过期，请重新登录');
  }

  /** 账号校验（ilanzou.dart:227-248）。 */
  async account(session) {
    const data = jObj(await this.call(session, '/user/account/map'), 'map');
    const user = jStr(data, 'userId');
    requireThat(user, '蓝奏优享未返回有效账号信息');
    this.sessions.update(session, { userId: user, account: jStr(data, 'account') });
    return {
      name: ifEmpty(ifEmpty(ifEmpty(jStr(data, 'nickName'), jStr(data, 'nickname')), jStr(data, 'account')), '蓝奏优享用户'),
      used: jInt(data, 'usedSize') * 1024,
      total: (jInt(data, 'totalSize') + jInt(data, 'vipSize') + jInt(data, 'rewardSize')) * 1024,
    };
  }

  async authenticate(credential) {
    const session = await this.openSession(credential ?? {}, { candidate: true });
    const account = await this.account(session);
    return { credentials: session.credential, account };
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录蓝奏云优享版', web: this.webLogin() };
      case 'token':
        return this.done(this.fieldsFrom(input.raw ?? ''), '请粘贴蓝奏云优享版的 appToken，或包含 appToken 和 uuid 的 JSON');
      case 'password': {
        const credential = await this.passwordLogin(input.username, input.password);
        return this.done(credential);
      }
      default:
        throw new AppError(`蓝奏优享不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  async loginPoll({ input = {}, data }) {
    if (data.mode !== 'web') throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    const raw = input?.webResult?.value ?? '';
    if (typeof raw !== 'string' || !raw.trim()) {
      return { kind: 'web', message: '请在网页中登录蓝奏云优享版', web: this.webLogin() };
    }
    const fields = this.fieldsFrom(raw);
    if (!Object.keys(fields).length) {
      return { kind: 'web', message: '请在网页中登录蓝奏云优享版', web: this.webLogin() };
    }
    return this.done(fields);
  }

  async done(credentials, invalidMessage = '蓝奏优享登录信息无效，请重试') {
    requireThat(credentials && Object.keys(credentials).length, invalidMessage);
    const result = await this.authenticate(this.browser.bindCredential('ilanzou', credentials));
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 服务接口 ─────────

  async probe({ auth }) {
    const result = await this.authenticate(auth ?? {});
    return { ok: true, account: result.account, authPatch: changedKeys(auth, result.credentials) };
  }

  async check() {
    return 'unsupported';
  }

  async shareResolve() {
    throw new AppError('蓝奏优享不支持分享链接解析', { code: 'unsupported_share' });
  }

  async shareList() {
    throw new AppError('蓝奏优享不支持分享链接解析', { code: 'unsupported_share' });
  }

  async shareFileUrl() {
    throw new AppError('蓝奏优享不支持分享链接解析', { code: 'unsupported_share' });
  }

  /** 个人盘列目录（ilanzou.dart:276-327）。 */
  async personalList({ parent = '0', auth }) {
    if (auth == null) throw new LoginRequired('请先登录蓝奏云优享版');
    const session = await this.openSession(auth);
    const result = [];
    const ids = new Set();
    for (let page = 1; page <= 1000; page++) {
      const data = await this.call(session, '/record/file/list', {
        extra: { offset: page, limit: 60, folderId: fileId(parent), type: 0 },
      });
      requireThat(Array.isArray(data.list), '蓝奏优享文件列表格式无效');
      const entries = objects(data.list);
      requireThat(entries.length === data.list.length, '蓝奏优享文件列表包含无效项目');
      let added = 0;
      for (const entry of entries) {
        const folder = jInt(entry, 'fileType') === 2;
        const id = `${folder ? 'd' : 'f'}:${fileId(jStr(entry, folder ? 'folderId' : 'fileId'))}`;
        const name = jStr(entry, folder ? 'folderName' : 'fileName');
        requireThat(name, '蓝奏优享未返回有效文件名');
        if (ids.has(id)) continue;
        ids.add(id);
        added++;
        result.push({
          id,
          name,
          displayName: null,
          isDirectory: folder,
          size: folder ? 0 : jInt(entry, 'fileSize') * 1024,
          parentId: parent,
          token: '',
          modifiedAt: ifEmpty(jStr(entry, 'updTime'), jStr(entry, 'addTime')),
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        });
      }
      const pages = jInt(data, 'totalPage');
      if ((pages > 0 ? page >= pages : entries.length < 60)) {
        return { files: result, authPatch: changedKeys(auth, session.credential) };
      }
      requireThat(added > 0, '蓝奏优享分页重复或不完整，请重新打开目录');
    }
    throw new AppError('蓝奏优享目录项目过多，请分目录打开');
  }

  /** 取链：/unproved/file/redirect（ilanzou.dart:329-394）。 */
  async personalFileUrl({ file, auth, forPlayback = false }) {
    requireThat(!file.isDirectory, '请选择要下载的文件');
    if (auth == null) throw new LoginRequired('请先登录蓝奏云优享版');
    const session = await this.openSession(auth);
    if (!session.field('userId')) await this.account(session);
    for (let attempt = 0; attempt < 2; attempt++) {
      const ts = this.now();
      const token = session.access;
      const id = fileId(file.id);
      const url = this.url('/unproved/file/redirect', session.field('uuid'), token, {
        timestamp: ts,
        extra: {
          enable: 1,
          downloadId: encrypt(`${id}|${session.field('userId')}`),
          auth: encrypt(`${id}|${ts}`),
        },
      });
      const response = await this.request('GET', url);
      if ([401, 403].includes(response.status)) {
        if (attempt === 0) {
          await this.renew(session, token);
          continue;
        }
        throw new LoginRequired('蓝奏优享登录已过期，请重新登录');
      }
      let location = response.header('location');
      if (response.successful && !location) {
        const data = response.json;
        if ([-1, -2].includes(jInt(data, 'code'))) {
          if (attempt === 0) {
            await this.renew(session, token);
            continue;
          }
          throw new LoginRequired('蓝奏优享登录已过期，请重新登录');
        }
        location = ifEmpty(jStr(data, 'url'), jStr(jObj(data, 'data'), 'url'));
      }
      requireThat(
        response.successful || [301, 302, 303, 307, 308].includes(response.status),
        '蓝奏优享未返回下载地址',
      );
      requireThat(location, '蓝奏优享未返回下载地址，请检查文件权限');
      location = checkedCloudUrl(new URL(location, API).toString(), '蓝奏优享下载地址无效');
      // 列表尺寸按 KiB 取整；真实长度由传输层探测
      return {
        url: location,
        headers: this.headers,
        fileName: file.name,
        expectedSize: null,
        checksumType: null,
        checksumValue: null,
        guestDownload: false,
        expiresAt: null,
        cleanupToken: null,
        authPatch: changedKeys(auth, session.credential),
      };
    }
    throw new AppError('蓝奏优享下载地址获取失败');
  }
}

/** 'd123' / 'f456' / '0' → 纯数字标识（ilanzou.dart:270-274）。 */
function fileId(value) {
  const raw = String(value ?? '').replace(/^[df]:/, '');
  requireThat(/^\d+$/.test(raw), '蓝奏优享文件标识无效，请刷新列表');
  return raw;
}

module.exports = { ILanzouDriver, encrypt, fileId, READ_STORAGE_SCRIPT };
