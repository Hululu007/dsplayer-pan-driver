'use strict';
// 小飞机网盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/feijipan.dart   FeijipanConnector（协议 + 密码登录 + 个人盘 + 分享）
//   lib/domain/auth.dart               WebLoginTarget.targets[feijipan]、LoginCredentials 的
//                                      plausible / normalize / candidate（WebTokens.fields feijipan 分支）
//                                      与 fromBrowser(feijipan) 的 Cookie 兜底
//   lib/domain/links.dart              _feijipanShareId / _feijipanCode
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore / Zone 身份 / Expando 浏览身份，替换为
// 「壳每次请求带 auth，响应回 authPatch」+ 每次操作自建 UA 身份（分享链身份固化在
// share.metadata.uaIdentity 随壳回传）；请求地址、加密、判据、UA 轮换白名单、错误文案原样保留。
// 未移植：上传 / 建分享 / 转存分享 / 建目录 / 重命名 / 移动 / 删除（feijipan.dart 管理接口与
// feijipan_upload.dart）。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, jList, ifEmpty } = require('../core/json');
const http = require('../core/http');
const { cookiePairs } = require('../core/credentials');
const { LoginCookieJar } = require('../core/cookie_jar');
const { checkedCloudUrl } = require('../core/token_session');
const { DesktopBrowserUaPool, pooled, BUILT_IN } = require('../core/ua_pool');
const { guarded } = require('../core/retry');
const webTokens = require('../core/web_tokens');

const API = 'https://api.feijipan.com';
const WEB = 'https://www.feijipan.com';
const AES_KEY = 'dingHao-disk-app';

/** 对应 feijipan.dart:59 encrypt（AES-ECB/PKCS7 → 小写 hex）。 @param {string} value */
function encrypt(value) {
  return require('../core/crypto').aesEcb(true, Buffer.from(String(value), 'utf8'), AES_KEY).toString('hex');
}

/** 对应 tokenQueryValue：appToken 查询值把 ':' 保持原样。 @param {string} value */
function tokenQueryValue(value) {
  return encodeQueryComponent(value).replace(/%3A/g, ':');
}

/** Dart Uri.encodeQueryComponent 同款（空格 → '+'，!'()~ 一并转义）。 @param {string} value */
function encodeQueryComponent(value) {
  return encodeURIComponent(String(value))
    .replace(/[!'()~]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
    .replace(/%20/g, '+');
}

/** 对应 feijipan.dart:78 decryptDownloadUrl（AES-ECB 解密下载直链）。 @param {string} value */
function decryptDownloadUrl(value) {
  requireThat(
    String(value).length <= 16384 && String(value).length % 32 === 0 && /^[0-9a-fA-F]+$/.test(String(value)),
    '小飞机下载地址格式异常',
  );
  try {
    const bytes = Buffer.from(String(value), 'hex');
    return checkedCloudUrl(require('../core/crypto').aesEcb(false, bytes, AES_KEY).toString('utf8'), '小飞机下载地址无效');
  } catch (e) {
    if (e instanceof AppError && e.message === '小飞机下载地址无效') throw e;
    throw new AppError('小飞机下载地址无法解码，请重新获取');
  }
}

/** 文件标识：剥掉 f:/d: 前缀并校验纯数字（feijipan.dart:400 id）。 @param {string} value */
function fileId(value) {
  const raw = String(value ?? '').replace(/^[df]:/, '');
  requireThat(/^\d+$/.test(raw), '小飞机文件标识无效，请刷新列表');
  return raw;
}

const isCode = (value) => String(value).length > 0 && !['http', 'https'].includes(String(value).toLowerCase());

/** 主路径 + hash 路由两段（links.dart:463 _parts）。 @param {string} url @returns {URL[]} */
function routeParts(url) {
  let uri;
  try {
    uri = new URL(url);
  } catch {
    return [];
  }
  const parts = [uri];
  const fragment = uri.hash.slice(1);
  const route = fragment.startsWith('/') || fragment.startsWith('?') ? fragment : `?${fragment}`;
  try {
    const parsed = new URL(route, 'https://feijipan.invalid');
    if (parsed.host === 'feijipan.invalid') parts.push(parsed); // fragment 自带主机名视为非法
  } catch {
    /* 非法 hash 忽略 */
  }
  return parts;
}

function hostMatches(url, domain) {
  try {
    const uri = new URL(url);
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return false;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    return host === domain || host.endsWith(`.${domain}`);
  } catch {
    return false;
  }
}

/** 分享 ID：/s/<4-64 位>，或站点根 hash 路由（links.dart:410 _feijipanShareId）。 @param {string} url */
function feijipanShareId(url) {
  if (!hostMatches(url, 'feijipan.com')) return null;
  let uri;
  try {
    uri = new URL(url);
  } catch {
    return null;
  }
  const route = /^\/s\/([A-Za-z0-9]{4,64})\/?$/;
  const direct = route.exec(uri.pathname)?.[1];
  if (direct) return direct;
  // hash 路由只可能挂在站点根
  if (uri.pathname && uri.pathname !== '/') return null;
  if (!uri.hash.startsWith('#/')) return null;
  let fragment;
  try {
    fragment = new URL(uri.hash.slice(1), 'https://feijipan.invalid');
  } catch {
    return null;
  }
  return fragment.host === 'feijipan.invalid' ? (route.exec(fragment.pathname)?.[1] ?? null) : null;
}

/** 提取码：官方复制动作用 code，别名次之；最后接受裸 4 位 fragment（links.dart:423 _feijipanCode）。 @param {string} url */
function feijipanCode(url) {
  const accepted = (value) => /^[A-Za-z0-9]{4}$/.test(value) && isCode(value);
  const parameters = (search) => {
    const out = {};
    for (const [key, value] of new URLSearchParams(search)) out[key.toLowerCase()] = value;
    return out;
  };
  for (const part of routeParts(url)) {
    const params = parameters(part.search);
    for (const key of ['code', 'pwd', 'pass', 'passcode', 'password', 'accesscode']) {
      const value = String(params[key] ?? '').trim();
      if (value && accepted(value)) return value;
    }
  }
  let fragment = '';
  try {
    fragment = new URL(url).hash.slice(1).trim();
  } catch {
    return null;
  }
  return accepted(fragment) ? fragment : null;
}

// ───────── 网页登录采集脚本（auth.dart:988-1003 readStorageScript 的 feijipan 分支） ─────────

const READ_SCRIPT = `(() => {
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

const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/** 403 时允许换 UA 重放的读接口白名单（feijipan.dart:202 _uaRetryPaths）。 */
const UA_RETRY_PATHS = new Set([
  '/ws/getUuid',
  '/ws/recommend/list',
  '/ws/share/list',
  '/ws/file/download',
  '/ws/file/redirect',
  '/app/user/account/map',
  '/app/user/info/map',
  '/app/record/file/list',
  '/ws/vod/results',
]);

/** JSON 拒绝属于鉴权/权限处理，只有非 JSON 响应才算浏览器拦截（feijipan.dart:214 _browserBlocked）。 @param {import('../core/http').HttpResult} response */
function browserBlocked(response) {
  try {
    response.json;
    return false;
  } catch {
    return true;
  }
}

/** 新旧凭据的差异（只回变化的键）。 @param {Record<string, any>|null} before @param {Record<string, any>} after */
function changedKeys(before, after) {
  const patch = {};
  for (const [key, value] of Object.entries(after ?? {})) {
    if (before?.[key] !== value) patch[key] = value;
  }
  return patch;
}

class FeijipanDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.pool = new DesktopBrowserUaPool();
    this.gateTail = Promise.resolve();
  }

  meta() {
    return {
      id: 'feijipan',
      label: '小飞机网盘',
      version: '0.1.0',
      loginModes: ['web', 'password', 'token'],
      supportsShare: true,
      // 分享列表与分享取链游客可用；个人盘浏览/下载需要登录
      shareRequiresAccount: false,
      downloadRequiresAccount: false,
      probeable: false,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/feijipan.dart',
          'lib/domain/auth.dart',
          'lib/domain/links.dart',
          'lib/domain/web_tokens.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[feijipan]），壳据此开登录 WebView。 */
  webLogin() {
    return {
      url: `${WEB}/console/files/0`,
      // 契约 §四.3：allowedHosts 是裸 host（壳按 host 匹配，带 scheme 不命中）
      allowedHosts: ['www.feijipan.com', 'api.feijipan.com', 'share.feijipan.com'],
      capture: 'script',
      script: READ_SCRIPT,
      scriptIntervalMs: 500,
      userAgent: DESKTOP_UA,
      desktopMode: true,
      // wenxi storageOriginRules 自动并入登录页 origin（auth.dart:1076-1079），这里显式列出
      storageOrigins: ['https://feijipan.com', 'https://www.feijipan.com', 'https://share.feijipan.com'],
    };
  }

  // ───────── 凭据 ─────────

  /** LoginCredentials.plausible(feijipan) → WebTokens.fields 非空。 @param {string} raw */
  plausible(raw) {
    return webTokens.plausible('feijipan', String(raw ?? ''));
  }

  normalize(raw) {
    const value = String(raw ?? '').trim();
    requireThat(this.plausible(value), '请粘贴小飞机网页登录的 appToken，或包含 appToken 和 uuid 的 JSON');
    return value;
  }

  /** 直填原文 → 凭据字段（LoginCredentials.candidate(feijipan)）。 @param {string} raw */
  candidate(raw) {
    return webTokens.fields('feijipan', this.normalize(raw));
  }

  /** @param {string} url */
  shareId(url) {
    return feijipanShareId(url);
  }

  /** 每次操作一个 UA 身份；分享链复用 openShare 固化在 metadata 里的身份。 @param {any} [share] */
  uaSession(share) {
    const session = this.pool.start();
    const saved = (share?.metadata ?? {}).uaIdentity ?? {};
    const value = String(saved.value ?? '');
    if (value && pooled(value)) {
      const identity = BUILT_IN.find((item) => item.value === value);
      if (identity) {
        session.current = identity;
        session.used = new Set([value]);
      }
    }
    return session;
  }

  // ───────── 请求（feijipan.dart:107 _url / 129 _headersFor / 139 _requestWithIdentity） ─────────

  /**
   * @param {string} path
   * @param {string} uuid
   * @param {string} token
   * @param {{extra?: Record<string, any>, timestamp?: number, ua?: any}} [options]
   */
  url(path, uuid, token, { extra = {}, timestamp, ua } = {}) {
    const identity = ua?.current;
    const values = {
      uuid,
      devType: 6,
      devCode: uuid,
      devModel: identity?.model ?? '',
      devVersion: identity?.version ?? '',
      appVersion: '',
      timestamp: encrypt(`${timestamp ?? this.now()}`),
      ...(token ? { appToken: token } : {}),
      ...(path !== '/ws/file/redirect' ? { extra: 2 } : {}),
      ...extra,
    };
    const search = Object.entries(values)
      .map(([key, value]) => `${encodeQueryComponent(key)}=${key === 'appToken' ? tokenQueryValue(`${value}`) : encodeQueryComponent(`${value}`)}`)
      .join('&');
    return `${API}${path}?${search}`;
  }

  /** @param {any} ua */
  headersFor(ua) {
    return {
      'User-Agent': ua.current.value,
      Origin: WEB,
      Referer: `${WEB}/`,
      'Accept-Language': 'zh-CN',
    };
  }

  /**
   * 单次请求，带 403 换 UA 重放与 409 访问验证重试（feijipan.dart:139 _requestWithIdentity）。
   * @param {any} ua @param {string} method @param {string} address @param {Record<string, any>|null} [body]
   */
  async requestWithIdentity(ua, method, address, body = null) {
    const freshCookies = () => new LoginCookieJar(['feijipan.com', 'www.feijipan.com', 'api.feijipan.com']);
    let jar = freshCookies();
    let url = address;
    let uri = new URL(url);
    let verificationRetries = 0;
    for (;;) {
      const cookies = jar.header(uri);
      const response = await http.request(method, url, {
        headers: {
          ...this.headersFor(ua),
          ...(cookies ? { Cookie: cookies } : {}),
        },
        ...(body == null ? {} : { body: JSON.stringify(body) }),
        ...(body == null ? {} : { contentType: 'application/json; charset=utf-8' }),
        followRedirects: false,
      });
      jar.absorb(uri, response);
      if (response.status === 403 && UA_RETRY_PATHS.has(uri.pathname) && browserBlocked(response) && ua.rotate()) {
        // 加密参数与签名保持逐字节不变，只替换 devModel / devVersion
        url = url
          .replace(/([?&]devModel=)[^&]*/, `$1${ua.current.model}`)
          .replace(/([?&]devVersion=)[^&]*/, `$1${ua.current.version}`);
        uri = new URL(url);
        jar = freshCookies();
        verificationRetries = 0;
        continue;
      }
      if (response.status === 409 && response.header('content-type').includes('text/html')) {
        if (verificationRetries++ === 0) continue;
        throw new AppError('小飞机的访问验证未通过，请稍后重试或使用网页登录');
      }
      return response;
    }
  }

  /** GET 走读重试预算（POST 一律不重放）。 @param {any} ua @param {string} method @param {string} address @param {Record<string, any>|null} [body] */
  async request(ua, method, address, body = null) {
    const isRead = method.toUpperCase() === 'GET' || method.toUpperCase() === 'HEAD';
    return isRead
      ? guarded(() => this.requestWithIdentity(ua, method, address, body))
      : this.requestWithIdentity(ua, method, address, body);
  }

  /** @param {import('../core/http').HttpResult} response */
  checked(response) {
    if (response.status === 401) {
      throw new LoginRequired('小飞机登录已过期，请重新登录');
    }
    const data = response.json;
    if (jInt(data, 'code') === -2) {
      throw new LoginRequired('小飞机登录已过期，请重新登录');
    }
    requireThat(
      response.successful && jInt(data, 'code') === 200,
      `小飞机请求失败（${ifEmpty(jStr(data, 'code'), `${response.status}`)}），请检查登录信息或稍后重试`,
    );
    return data;
  }

  // ───────── 会话（feijipan.dart:238 _uuid / 245 _login / 279 _session / 297 _renew / 318 _call） ─────────

  /** @param {any} ua */
  async uuid(ua) {
    const data = this.checked(await this.request(ua, 'GET', this.url('/ws/getUuid', '', '', { ua })));
    const value = jStr(data, 'uuid');
    requireThat(/^[A-Za-z0-9_-]{8,128}$/.test(value), '小飞机未返回有效设备标识');
    return value;
  }

  /** @param {any} ua @param {string} username @param {string} password @param {string} uuid */
  async login(ua, username, password, uuid) {
    const data = this.checked(
      await this.request(ua, 'POST', this.url('/ws/login', uuid, '', { ua }), { loginName: username, loginPwd: password }),
    );
    const token = jStr(jObj(data, 'data'), 'appToken');
    requireThat(webTokens.validILanzouToken(token), '小飞机未返回登录凭据，请切换网页登录');
    return token;
  }

  /** 串行闸（对应 AsyncGate）。 @template T @param {() => Promise<T>} action */
  gate(action) {
    const result = this.gateTail.then(action);
    this.gateTail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /**
   * 打开会话副本：无 uuid 时补一个（对应 _session）。会话是凭据的浅拷贝，原对象不动。
   * @param {Record<string, any>|null} credential @param {{ua?: any}} [options]
   */
  async session(credential, { ua } = {}) {
    const working = { ...(credential ?? {}) };
    if (String(working.uuid ?? '')) return working;
    return this.gate(async () => {
      if (!String(working.uuid ?? '')) {
        working.uuid = await this.uuid(ua ?? this.pool.start());
      }
      return working;
    });
  }

  /**
   * 用账号密码换新 token（对应 _renew）。
   * @param {Record<string, any>} session @param {string} rejected @param {any} ua
   */
  async renew(session, rejected, ua) {
    return this.gate(async () => {
      if (String(session.accessToken ?? '') !== rejected && String(session.accessToken ?? '')) return;
      if (!String(session.username ?? '') || !String(session.password ?? '')) {
        throw new LoginRequired('小飞机登录已过期，请重新登录');
      }
      const token = await this.login(ua, String(session.username ?? ''), String(session.password ?? ''), String(session.uuid ?? ''));
      session.primary = token;
      session.accessToken = token;
    });
  }

  /**
   * 带登录态的 API 调用（对应 _call：GET 无 body / POST 有 body，失效自动重登一次）。
   * @param {Record<string, any>} session @param {string} path
   * @param {{body?: Record<string, any>, extra?: Record<string, any>, ua?: any}} [options]
   */
  async call(session, path, { body, extra = {}, ua } = {}) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const token = String(session.accessToken ?? '');
      const response = await this.request(
        ua,
        body == null ? 'GET' : 'POST',
        this.url(`/app${path}`, String(session.uuid ?? ''), token, { extra, ua }),
        body ?? null,
      );
      try {
        return this.checked(response);
      } catch (e) {
        if (!(e instanceof LoginRequired) || attempt !== 0) throw e;
        await this.renew(session, token, ua);
      }
    }
    throw new LoginRequired('小飞机登录已过期，请重新登录');
  }

  // ───────── 账号（feijipan.dart:343 _account） ─────────

  /** @param {Record<string, any>} session @param {any} ua */
  async account(session, ua) {
    const data = jObj(await this.call(session, '/user/account/map', { ua }), 'map');
    const userInfo = jObj(await this.call(session, '/user/info/map', { ua }), 'map');
    const user = jStr(data, 'userId');
    requireThat(/^\d+$/.test(user) && jStr(userInfo, 'userId') === user, '小飞机未返回一致的账号身份，请重新登录');
    session.userId = user;
    session.account = jStr(data, 'account');
    return {
      name: ifEmpty(
        ifEmpty(ifEmpty(ifEmpty(jStr(userInfo, 'userName'), jStr(data, 'nickName')), jStr(data, 'nickname')), jStr(data, 'account')),
        '小飞机用户',
      ),
      used: jInt(data, 'usedSize') * 1024,
      total: (jInt(data, 'totalSize') + jInt(data, 'vipSize') + jInt(data, 'contractSize') + jInt(data, 'rewardSize')) * 1024,
    };
  }

  /** 登录确认（对应 authenticate）。 @param {Record<string, any>} credential */
  async authenticate(credential) {
    const ua = this.pool.start();
    const session = await this.session(credential, { ua });
    const account = await this.account(session, ua);
    return { credentials: session, account };
  }

  // ───────── 文件项（feijipan.dart:460 _file） ─────────

  /** @param {Record<string, any>} row @param {string} parent */
  file(row, parent) {
    const type = jInt(row, 'fileType');
    requireThat(type === 1 || type === 2, '小飞机返回了不支持的文件类型');
    const directory = type === 2;
    const raw = fileId(jStr(row, directory ? 'folderId' : 'fileId'));
    const name = jStr(row, directory ? 'folderName' : 'fileName');
    requireThat(name.trim().length > 0, '小飞机未返回文件名');
    return {
      id: `${directory ? 'd' : 'f'}:${raw}`,
      name,
      displayName: null,
      size: directory ? 0 : Math.round((Number(jStr(row, 'fileSize')) || 0) * 1024),
      isDirectory: directory,
      parentId: parent,
      token: '',
      modifiedAt: ifEmpty(jStr(row, 'updTime'), jStr(row, 'addTime')),
      thumbnailUrl: null,
      hashType: null,
      hashValue: null,
    };
  }

  // ───────── 分享（feijipan.dart:406 _sharePage / 479 _shareFiles） ─────────

  /** @param {any} share @param {string} parent @param {number} page @param {any} ua */
  async sharePage(share, parent, page, ua) {
    const root = parent === 'share-root';
    const response = await this.request(
      ua,
      'POST',
      this.url(root ? '/ws/recommend/list' : '/ws/share/list', String(share.metadata.uuid ?? ''), '', {
        ua,
        extra: {
          shareId: String(share.metadata.shareId ?? ''),
          code: String(share.metadata.code ?? ''),
          offset: page,
          limit: 60,
          ...(root ? { type: 0 } : {}),
          ...(!root ? { folderId: fileId(parent) } : {}),
        },
      }),
    );
    const data = this.checked(response);
    if ([1, 2].includes(jInt(data, 'status', -9))) {
      throw new AppError('小飞机分享需要正确的提取码，请填写后重试');
    }
    requireThat(jInt(data, 'status', 0) !== -1, '小飞机分享已失效或暂不可用');
    requireThat(Array.isArray(data.list), '小飞机分享列表格式异常');
    return data;
  }

  /** @param {any} share @param {string} parent @param {any} ua */
  async shareFiles(share, parent, ua) {
    if (parent !== share.rootId) await this.sharePage(share, share.rootId, 1, ua);
    const result = [];
    const seen = new Set();
    for (let page = 1; page <= 1000; page++) {
      const data = await this.sharePage(share, parent, page, ua);
      const top = jList(data, 'list');
      requireThat(top.length === data.list.length, '小飞机分享列表包含无效项目');
      const rows = top.flatMap((row) => (Array.isArray(row.fileList) ? jList(row, 'fileList') : [row]));
      for (const row of rows) {
        const file = this.file(row, parent);
        requireThat(!seen.has(file.id), '小飞机分享分页重复，请重新解析');
        seen.add(file.id);
        result.push(file);
      }
      const pages = jInt(data, 'totalPage');
      requireThat(page === 1 || rows.length > 0, '小飞机分享分页不完整，请重新解析');
      if (pages > 0 ? page >= pages : rows.length < 60) return result;
      requireThat(rows.length > 0, '小飞机分享分页不完整，请重新解析');
    }
    throw new AppError('小飞机分享目录过大，请分目录打开');
  }

  // ───────── 列目录（feijipan.dart:511 _list） ─────────

  /**
   * @param {any} share @param {string} parentId @param {Record<string, any>|null} credential
   * @returns {Promise<{files: any[], authPatch: Record<string, string>}>}
   */
  async list(share, parentId, credential) {
    const ua = this.uaSession(share);
    if (share.mode === 'share') {
      return { files: await this.shareFiles(share, parentId, ua), authPatch: {} };
    }
    if (credential == null) throw new LoginRequired('请先登录小飞机网盘');
    const before = { ...credential };
    const session = await this.session(credential, { ua });
    const result = [];
    const ids = new Set();
    for (let page = 1; page <= 1000; page++) {
      const data = await this.call(session, '/record/file/list', {
        ua,
        extra: { offset: page, limit: 60, folderId: fileId(parentId), type: 0 },
      });
      requireThat(Array.isArray(data.list), '小飞机文件列表格式无效');
      const entries = jList(data, 'list');
      requireThat(entries.length === data.list.length, '小飞机文件列表包含无效项目');
      let added = 0;
      for (const entry of entries) {
        const file = this.file(entry, parentId);
        if (ids.has(file.id)) continue;
        ids.add(file.id);
        added++;
        result.push(file);
      }
      const pages = jInt(data, 'totalPage');
      requireThat(page === 1 || added > 0, '小飞机分页重复或不完整，请重新打开目录');
      if (pages > 0 ? page >= pages : entries.length < 60) {
        return { files: result, authPatch: changedKeys(before, session) };
      }
      requireThat(added > 0, '小飞机分页重复或不完整，请重新打开目录');
    }
    throw new AppError('小飞机目录项目过多，请分目录打开');
  }

  // ───────── 取链（feijipan.dart:553 _download / 624 _shareDownload） ─────────

  /**
   * 个人盘文件取链（对应 _download：/ws/file/redirect 跳转或 JSON url）。
   * @param {Record<string, any>} session @param {any} file @param {any} ua
   */
  async downloadPersonal(session, file, ua) {
    if (!String(session.userId ?? '')) await this.account(session, ua);
    for (let attempt = 0; attempt < 2; attempt++) {
      const ts = this.now();
      const token = String(session.accessToken ?? '');
      const address = this.url('/ws/file/redirect', String(session.uuid ?? ''), token, {
        ua,
        timestamp: ts,
        extra: {
          enable: 1,
          downloadId: encrypt(`${fileId(file.id)}|${String(session.userId ?? '')}`),
          auth: encrypt(`${fileId(file.id)}|${ts}`),
        },
      });
      const response = await this.request(ua, 'GET', address);
      if (response.status === 403 && browserBlocked(response)) {
        throw new AppError('小飞机下载请求被拦截（HTTP 403），请稍后重试');
      }
      if ([401, 403].includes(response.status)) {
        if (attempt === 0) {
          await this.renew(session, token, ua);
          continue;
        }
        throw new LoginRequired('小飞机登录已过期，请重新登录');
      }
      let location = response.header('location');
      if (response.successful && !location) {
        const data = response.json;
        if (jInt(data, 'code') === -2) {
          if (attempt === 0) {
            await this.renew(session, token, ua);
            continue;
          }
          throw new LoginRequired('小飞机登录已过期，请重新登录');
        }
        location = ifEmpty(jStr(data, 'url'), jStr(jObj(data, 'data'), 'url'));
      }
      requireThat(response.successful || [301, 302, 303, 307, 308].includes(response.status), '小飞机未返回下载地址');
      requireThat(location, '小飞机未返回下载地址，请检查文件权限');
      const url = checkedCloudUrl(new URL(location, API).toString(), '小飞机下载地址无效');
      // 列表尺寸按 KiB 取整，真实长度交给传输层探测
      return {
        url,
        headers: this.headersFor(ua),
        fileName: file.name,
        expectedSize: null,
        checksumType: null,
        checksumValue: null,
        guestDownload: false,
        expiresAt: null,
        cleanupToken: null,
      };
    }
    throw new AppError('小飞机下载地址获取失败');
  }

  /**
   * 分享文件取链（对应 _shareDownload：分享接口返回加密 URL）。登录态在分享校验之后才建立。
   * @param {any} share @param {any} file @param {Record<string, any>|null} credential @param {any} ua
   * @returns {Promise<{url: string, headers: Record<string,string>, fileName: string, expectedSize: null,
   *   checksumType: null, checksumValue: null, guestDownload: boolean, expiresAt: null, cleanupToken: null,
   *   authPatch: Record<string, string>}>}
   */
  async downloadShare(share, file, credential, ua) {
    requireThat(!file.isDirectory, '请选择要下载的文件');
    // 取链前先刷新分享成员与提取码校验
    const files = await this.shareFiles(share, file.parentId || share.rootId, ua);
    requireThat(
      files.some((item) => item.id === file.id && !item.isDirectory),
      '小飞机文件已不在此分享中，请重新解析',
    );
    const before = credential == null ? null : { ...credential };
    let session = null;
    if (credential != null) {
      session = await this.session(credential, { ua });
      if (!String(session.userId ?? '')) await this.account(session, ua);
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      const token = session ? String(session.accessToken ?? '') : '';
      const stamp = this.now();
      const response = await this.request(
        ua,
        'GET',
        this.url('/ws/file/download', session ? String(session.uuid ?? '') : String(share.metadata.uuid ?? ''), token, {
          ua,
          timestamp: stamp,
          extra: {
            shareId: String(share.metadata.shareId ?? ''),
            code: String(share.metadata.code ?? ''),
            enable: 1,
            downloadId: encrypt(`${fileId(file.id)}|${session ? String(session.userId ?? '') : ''}`),
            auth: encrypt(`${fileId(file.id)}|${stamp}`),
          },
        }),
      );
      let data;
      try {
        data = this.checked(response);
      } catch (e) {
        if (!(e instanceof LoginRequired) || session == null || attempt !== 0) throw e;
        await this.renew(session, token, ua);
        continue;
      }
      const url = decryptDownloadUrl(jStr(data, 'downloadUrl'));
      return {
        url,
        headers: this.headersFor(ua),
        fileName: file.name,
        expectedSize: null,
        checksumType: null,
        checksumValue: null,
        guestDownload: session == null,
        expiresAt: null,
        cleanupToken: null,
        authPatch: session ? changedKeys(before, session) : {},
      };
    }
    throw new LoginRequired('小飞机登录已过期，请重新登录');
  }

  // ───────── 服务接口 ─────────

  /**
   * 分享解析（feijipan.dart:437 _openShare）：匿名可用。
   * @param {{url: string, password?: string, auth?: Record<string, any>|null}} args
   */
  async shareResolve({ url, password = '' }) {
    const shareId = this.shareId(url);
    const code = password || feijipanCode(url) || '';
    requireThat(shareId, '无法识别小飞机分享链接');
    const ua = this.pool.start();
    const share = {
      mode: 'share',
      title: '小飞机分享',
      rootId: 'share-root',
      metadata: {
        shareId,
        uuid: await this.uuid(ua),
        code,
        uaIdentity: { value: ua.current.value, model: ua.current.model, version: ua.current.version },
      },
      sourceLink: { url, shareId, passcode: code },
    };
    await this.sharePage(share, share.rootId, 1, ua);
    const { files } = await this.list(share, share.rootId, null);
    return { share, files, authPatch: {} };
  }

  /** @param {{share: any, parent?: string, auth?: Record<string, any>|null}} args */
  async shareList({ share, parent = '', auth = null }) {
    return this.list(share, parent || share.rootId, auth);
  }

  /** @param {{share: any, file: any, auth?: Record<string, any>|null, forPlayback?: boolean}} args */
  async shareFileUrl({ share, file, auth = null }) {
    const ua = this.uaSession(share);
    return this.downloadShare(share, file, auth, ua);
  }

  /** @param {{parent?: string, auth?: Record<string, any>|null}} args */
  async personalList({ parent = '0', auth }) {
    const share = { mode: 'personal', rootId: '0', metadata: {} };
    return this.list(share, parent || '0', auth);
  }

  /** @param {{file: any, auth?: Record<string, any>|null, forPlayback?: boolean}} args */
  async personalFileUrl({ file, auth }) {
    const ua = this.pool.start();
    requireThat(!file.isDirectory, '请选择要下载的文件');
    if (auth == null) throw new LoginRequired('请先登录小飞机网盘');
    const before = { ...auth };
    const session = await this.session(auth, { ua });
    const spec = await this.downloadPersonal(session, file, ua);
    return { ...spec, authPatch: changedKeys(before, session) };
  }

  /** @param {{item: {url: string, password?: string}}} _args 小飞机没有 wenxi 探针 */
  async check(_args) {
    return 'unsupported';
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录小飞机网盘', web: this.webLogin() };
      case 'token':
        return this.done(this.candidate(String(input.raw ?? '')));
      case 'password': {
        const username = String(input.username ?? '').trim();
        const password = String(input.password ?? '');
        if (!username || !password) {
          return { kind: 'password', message: '请输入小飞机账号和密码' };
        }
        data.username = username;
        data.password = password;
        return this.donePassword(input, data);
      }
      default:
        throw new AppError(`小飞机不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web':
        return this.finishWeb(input, data);
      case 'password':
        return this.donePassword(input, data);
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  /** @param {any} input @param {Record<string, any>} data */
  async donePassword(input, data) {
    const username = String(input?.username ?? data.username ?? '').trim();
    const password = String(input?.password ?? data.password ?? '');
    requireThat(username && password, '请输入小飞机账号和密码');
    requireThat(username.length <= 254 && password.length <= 256, '账号或密码过长');
    const ua = this.pool.start();
    const uuid = await this.uuid(ua);
    const token = await this.login(ua, username, password, uuid);
    return this.done({ primary: token, accessToken: token, uuid, username, password, authType: 'passwordToken' });
  }

  /** @param {any} input @param {Record<string, any>} data */
  async finishWeb(input, data) {
    const wr = input?.webResult ?? {};
    const value = typeof wr.value === 'string' ? wr.value : '';
    let fields = webTokens.fields('feijipan', value);
    if (!Object.keys(fields).length) {
      // fromBrowser 兜底：localStorage 没采到时从 Cookie 里取 appToken（auth.dart:322-329）
      const decoded = webTokens.decode(value);
      const cookie = cookiePairs(String(wr.cookies ?? ''));
      fields = webTokens.fields('feijipan', JSON.stringify({ appToken: cookieToken(cookie, 'appToken'), uuid: jStr(decoded, 'uuid') }));
    }
    if (!Object.keys(fields).length) {
      return { kind: 'web', message: '请在网页中登录小飞机网盘', web: this.webLogin() };
    }
    data.fields = fields;
    return this.done(fields);
  }

  /** @param {Record<string, any>} credential */
  async done(credential) {
    const result = await this.authenticate(credential);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── probe ─────────

  /** @param {{auth: Record<string, any>|null}} args */
  async probe({ auth }) {
    if (auth == null) throw new LoginRequired('请先登录小飞机网盘');
    const before = { ...auth };
    const ua = this.pool.start();
    const session = await this.session(auth, { ua });
    const account = await this.account(session, ua);
    return { ok: true, account, authPatch: changedKeys(before, session) };
  }
}

/** Cookie 串里的 token 值（auth.dart:307 token：解码 + 剥引号）。 @param {Record<string, string>} pairs @param {string} name */
function cookieToken(pairs, name) {
  let value = pairs[name] ?? '';
  if (!value) return '';
  try {
    value = decodeURIComponent(value);
    if (value.startsWith('"')) {
      const parsed = JSON.parse(value);
      if (typeof parsed === 'string') value = parsed;
    }
  } catch {
    return '';
  }
  return value || '';
}

module.exports = {
  FeijipanDriver,
  API,
  WEB,
  AES_KEY,
  encrypt,
  decryptDownloadUrl,
  fileId,
  feijipanShareId,
  feijipanCode,
  READ_SCRIPT,
  UA_RETRY_PATHS,
};
