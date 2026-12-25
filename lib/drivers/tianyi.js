'use strict';
// 天翼云盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/tianyi.dart        TianyiConnector（会话/校验/Cookie 吸收/分享/取链）
//   lib/data/providers/tianyi_login.dart  账号密码登录 + 短信二次验证（见 tianyi_login.js）
//   lib/data/providers/tianyi_captcha.dart 滑块/点选验证码（见 tianyi_captcha.js）
//   lib/domain/tianyi_web_login.dart      网页登录目标与凭据编码
//   lib/domain/tianyi_share.dart          访问码判定
//   lib/data/resource_link_probe.dart     _tianyi（分享有效性检测，匿名）
// 无状态化：CredentialStore / Zone owner 比对替换为「壳带 auth，驱动回 authPatch」。
// 未移植：家庭云（familyId 线路）、上传/秒传、删除/移动/重命名/建分享。

const { AsyncLocalStorage } = require('node:async_hooks');
const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jBool, jObj, asJson, ifEmpty, query, form, tryInt, newId } = require('../core/json');
const http = require('../core/http');
const { md5 } = require('../core/crypto');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded, withoutRetries } = require('../core/retry');
const probe = require('../core/probe');
const { pathId, queryId } = require('../core/links');
const { cookiePairs, mergeCookies, CONTROL } = require('../core/credentials');
const tianyiLogin = require('./tianyi_login');
const { TianyiCaptchaClient, parseGesture, gesturePageUrl, GESTURE_SCRIPT } = require('./tianyi_captcha');

const ORIGIN = 'https://cloud.189.cn';
const OPEN_ORIGIN = 'https://api.cloud.189.cn';
const H5_ORIGIN = 'https://h5.cloud.189.cn';
const FAMILY_APP_KEY = '600100422';
const FAMILY_SESSION_PATH = 'portal/v2/getUserBriefInfo';
const FAMILY_TOKEN_PATH = 'open/oauth2/getAccessTokenBySsKey';
const ROOT = '-11';
const WEB_UA = tianyiLogin.WEB_UA;
const MOBILE_UA =
  'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36';
const PAGE_SIZE = 60;
const AUTO_FAILED_MESSAGE = '天翼自动登录失败，请重新登录或切换网页登录';
const HINT = '请粘贴天翼官网登录后的完整 Cookie，需包含 COOKIE_LOGIN_USER 或 LOGIN_USER';

const SESSION_INVALID_CODES = new Set([
  'InvalidSessionKey',
  'CommonInvalidSessionKey',
  'SafeAccessLoginTimeout',
  'InvalidAccessToken',
  'AccessTokenHasExpired',
  'AccessTokenHasExired',
  'FamilyAccessTokenInvalid',
  'UserNotLogin',
]);

/** 可选视频路线可重试的临时状态（wenxi ReadRetryScope.transientStatuses；retry.js 未导出，此处本地定义） */
const TRANSIENT_STATUSES = new Set([408, 425, 429, 500, 502, 503, 504]);

const MESSAGE_MAP = {
  FileTooLarge: '天翼当前操作触发文件大小限制（FileTooLarge）',
  AccessCodeError: '天翼访问码错误，请检查后重新解析',
  ShareAccessCodeError: '天翼访问码错误，请检查后重新解析',
  ShareAccessCodeNotMatch: '天翼访问码错误，请检查后重新解析',
  ShareAccessCodeFaildCountOver: '天翼要求验证码，请先在官方分享页面完成验证后重试',
  InvalidVerifyCode: '天翼要求验证码，请先在官方分享页面完成验证后重试',
  ShareNotFound: '天翼分享已取消或过期，请确认链接',
  ShareInfoNotFound: '天翼分享已取消或过期，请确认链接',
  ShareExpired: '天翼分享已取消或过期，请确认链接',
  ShareExpiredError: '天翼分享已取消或过期，请确认链接',
  ShareCanceled: '天翼分享已取消或过期，请确认链接',
  ShareAuditWaiting: '天翼分享正在审核，请稍后重试',
  ShareAuditNo: '天翼分享暂不可访问，请在官网确认分享状态',
  ShareAuditNotPass: '天翼分享暂不可访问，请在官网确认分享状态',
  ShareNotReceiver: '天翼分享暂不可访问，请在官网确认分享状态',
  FileNotFound: '天翼文件不存在，请刷新列表',
  FileNotFoundError: '天翼文件不存在，请刷新列表',
  MemberInfoNotExist: '当前账号已无法访问该家庭云，请重新选择家庭',
  FamilyNotFound: '当前账号已无法访问该家庭云，请重新选择家庭',
  InvalidFamilyId: '当前账号已无法访问该家庭云，请重新选择家庭',
  InsufficientStorageSpace: '天翼网盘空间不足，无法转存，请清理空间后重试',
  InsufficientSpace: '天翼网盘空间不足，无法转存，请清理空间后重试',
  NotEnoughSpace: '天翼网盘空间不足，无法转存，请清理空间后重试',
};

class TianyiSessionExpired extends LoginRequired {
  constructor() {
    super('天翼登录已失效，请重新登录');
    this.name = 'TianyiSessionExpired';
  }
}
class TianyiPublicLoginRequired extends LoginRequired {
  constructor() {
    super('天翼要求登录后访问此分享，请先登录天翼云盘');
    this.name = 'TianyiPublicLoginRequired';
  }
}
class TianyiFileTooLarge extends AppError {
  constructor() {
    super('天翼未返回可用下载链接（文件大小限制），请稍后重试或在网页版确认', { code: 'file_too_large' });
    this.name = 'TianyiFileTooLarge';
  }
}
/** 可选视频路线的临时性 HTTP 失败（wenxi HttpRequestFailure 等价物）。 */
class TianyiTransient extends AppError {
  constructor(status) {
    super(`天翼视频取链接口暂时不可用（HTTP ${status}）`, { code: 'transient', retryable: true });
    this.status = status;
    this.name = 'TianyiTransient';
  }
}

const flag = (value) => {
  if ([true, 'true', 1, '1'].includes(/** @type {any} */ (value))) return true;
  if ([false, 'false', 0, '0'].includes(/** @type {any} */ (value))) return false;
  return null;
};

/** 访问码判定（tianyi_share.dart）。 */
function tianyiNeedsAccessCode(info) {
  if (jInt(info, 'shareType') === 1) return false;
  if (jInt(info, 'shareType') === 3) return true;
  return flag(info.needAccessCode) === true;
}

const isVideo = (name) => ['mp4', 'mkv', 'avi', 'mov', 'flv', 'ts', 'm3u8', 'm4v', 'webm', 'wmv'].includes(String(name).split('.').pop().toLowerCase());
const isTransient = (e) => e && (e.retryable === true || e.code === 'network' || e.code === 'timeout' || e.code === 'transient');

/** 官方 web 客户端签名：未转义的 k=v 排序后 md5（tianyi.dart:417-425）。 */
function accessSignature(values) {
  const pairs = Object.entries(values)
    .map(([key, value]) => `${key}=${value ?? ''}`)
    .sort();
  return md5(pairs.join('&'));
}

/** 非交互式密码登录（自动重登用；wenxi verifyCaptcha/verifySms 为 null 的路径）。
 *  @returns {Promise<string>} 落定后的云盘 Cookie */
async function passwordLoginNonInteractive(session, username, password) {
  const account = String(username).trim();
  requireThat(account.length > 0 && String(password).length > 0, '请输入天翼账号和密码');
  requireThat(account.length <= 254 && String(password).length <= 256, '账号或密码过长');
  await session.prepare();
  const encryptedUser = session.encrypt(account);
  const encryptedPassword = session.encrypt(password);
  const need = await session.post('oauth2/needcaptcha.do', {
    accountType: jStr(session.config, 'accountType'),
    userName: session.encrypt(
      jStr(session.config, 'accountType') === '01' ? account : `${account}${jStr(session.config, 'mailSuffix')}`,
    ),
    appKey: jStr(session.config, 'appKey'),
  });
  requireThat(need.successful && ['0', '1'].includes(need.body.trim()), '天翼验证码状态读取失败，请稍后重试');
  requireThat(need.body.trim() !== '1', '天翼需要安全验证，请使用账号密码登录页面完成验证');
  for (let attempt = 0; attempt < 3; attempt++) {
    const result = session.json(
      await session.post('oauth2/loginSubmit.do', {
        ...session.loginFields,
        version: 'v2.0',
        apToken: '',
        userName: encryptedUser,
        epd: encryptedPassword,
        dynamicCheck: 'FALSE',
      }),
    );
    const code = jInt(result, 'result', -99999);
    if (code === 0) {
      const target = jStr(result, 'toUrl');
      requireThat(tianyiLogin.TianyiLoginSession.trusted(target), '天翼登录回调地址无效');
      await session.follow(new URL(target));
      const cookie = session.cookies.header(new URL(tianyiLogin.IDENTITY_URL));
      requireThat(cookie && /(?:^|; )(?:COOKIE_LOGIN_USER|LOGIN_USER)=/.test(`; ${cookie}`), '天翼尚未返回有效云盘登录状态，请重新登录');
      return cookie;
    }
    if ((code === -2 || code === -1101) && attempt < 2) {
      requireThat(false, '天翼需要安全验证，请使用账号密码登录页面完成验证');
    }
    if (code === -133) {
      requireThat(false, '天翼要求短信验证，请在账号密码登录页面继续验证');
    }
    throw new AppError(tianyiLogin.loginError(code));
  }
  throw new AppError('天翼安全验证未完成，请重新登录');
}

class TianyiDriver {
  /**
   * @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function,
   *          loginQuotaTimeoutMs?: number}} [deps]
   */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.loginQuotaTimeoutMs = deps.loginQuotaTimeoutMs ?? 3000;
    // 验证码打包器注入（同 wenxi 构造器注入 LoginRsa 的口径，测试用）
    this.captchaPack = deps.captchaPack ?? null;
    this.cloudUa = new CloudBrowserUa();
    this.zone = new AsyncLocalStorage();
    this.accessToken = null;
    /** @type {Map<string, Promise<Record<string, string>>>} 密码自动重登去重 */
    this.refreshing = new Map();
  }

  meta() {
    return {
      id: 'tianyi',
      label: '天翼云盘',
      version: '0.1.0',
      // wenxi 直填 Cookie 入口 normalize/candidate（auth.dart:412-420）已移植
      loginModes: ['web', 'password', 'cookie'],
      supportsShare: true,
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/tianyi.dart',
          'lib/data/providers/tianyi_login.dart',
          'lib/data/providers/tianyi_captcha.dart',
          'lib/domain/tianyi_web_login.dart',
          'lib/domain/tianyi_share.dart',
          'lib/domain/auth.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[tianyi]，auth.dart:912-924）。 */
  webLogin() {
    return {
      url: tianyiLogin.LOGIN_URL,
      allowedHosts: ['cloud.189.cn', 'm.cloud.189.cn', 'h5.cloud.189.cn', 'open.e.189.cn'],
      capture: 'cookie',
      cookieDomains: [
        'https://cloud.189.cn/api/',
        'https://cloud.189.cn/web/',
        'https://cloud.189.cn/',
        'https://m.cloud.189.cn/',
        'https://h5.cloud.189.cn/',
        'https://api.cloud.189.cn/',
      ],
      clearCookieDomains: ['https://open.e.189.cn/'],
      userAgent: WEB_UA,
      desktopMode: true,
      // 壳在云盘域任一身份 Cookie 落定即可结束采集（wenxi 按域逐个读取）
      readyWhen: { type: 'cookie_has', names: ['COOKIE_LOGIN_USER'] },
      // Browser-Id 指纹：壳拦截云盘域 /api/ 请求的 Browser-Id 头，放 webResult.requestHeaders
    };
  }

  // ───────── 凭据 ─────────

  plausible(raw) {
    const value = String(raw ?? '');
    if (!value.trim() || CONTROL.test(value)) return false;
    const cookie = tianyiLogin.cookieOf(value);
    if (CONTROL.test(cookie)) return false;
    const pairs = cookiePairs(cookie);
    return 'COOKIE_LOGIN_USER' in pairs || 'LOGIN_USER' in pairs;
  }

  normalize(raw) {
    let value = String(raw ?? '').trim();
    value = tianyiLogin.encode(mergeCookies([tianyiLogin.cookieOf(value)]), tianyiLogin.decode(value).browserId, {
      candidates: tianyiLogin.cookieCandidates(value),
    });
    requireThat(this.plausible(value), HINT);
    return value;
  }

  shareId(url) {
    const uri = tianyiLogin.tryUrl(url);
    if (!uri || !['http:', 'https:'].includes(uri.protocol) || uri.username) return null;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    if (host !== '189.cn' && !host.endsWith('.189.cn')) return null;
    // /web/share?code=… → /t/{id} → 任意 query 的 code（links.dart:498-503）
    if (uri.pathname === '/web/share') {
      const code = queryId(url, 'code');
      if (code) return code;
    }
    return pathId(url, '/t/([A-Za-z0-9]+)') ?? queryId(url, 'code');
  }

  // ───────── 会话（tianyi.dart:87-149）─────────

  /** @param {Record<string, any>|null} value */
  required(value) {
    if (value == null || !this.plausible(value.primary)) {
      throw new LoginRequired('请先登录天翼云盘');
    }
    return value;
  }

  hasPassword(credential) {
    return (
      credential?.authType === 'passwordCookie' &&
      Boolean(String(credential.username ?? '').trim()) &&
      Boolean(String(credential.password ?? ''))
    );
  }

  /**
   * 建立会话并执行动作；完成后把 owner 快照相对原凭据的变化作为 authPatch 附加。
   * @template T
   * @param {Record<string, any>|null} auth
   * @param {() => Promise<T>} action
   * @param {{candidate?: boolean, fresh?: boolean}} [options]
   */
  async run(auth, action, { candidate = false, fresh = false } = {}) {
    if (!candidate && !fresh && this.zone.getStore()) {
      this.checkpoint();
      return action();
    }
    let owner = null;
    let cookie = '';
    let browserId = '';
    if (auth != null) {
      this.required(auth);
      if (!candidate) owner = { ...auth };
      const source = owner ?? auth;
      const normalized = this.normalize(source.primary);
      cookie = tianyiLogin.cookieOf(normalized);
      browserId = ifEmpty(
        tianyiLogin.browserIdOf(source.browserId),
        tianyiLogin.browserIdOf(tianyiLogin.decode(normalized).browserId),
      );
    }
    return this.zone.run({ cookie, browserId, owner, auth: auth ?? null }, async () => {
      this.checkpoint();
      const result = await action();
      this.checkpoint();
      const patch = this.patch();
      return result && typeof result === 'object' && !Array.isArray(result)
        ? { ...result, authPatch: { ...(result.authPatch ?? {}), ...patch } }
        : result;
    });
  }

  checkpoint() {
    const session = this.zone.getStore();
    if (!session?.owner) return;
    if (String(session.owner.autoLoginBlocked ?? '') === '1') {
      throw new LoginRequired(AUTO_FAILED_MESSAGE);
    }
  }

  /** owner 快照相对原凭据的差异（primary / 自动重登字段）。 */
  patch() {
    const session = this.zone.getStore();
    if (!session?.owner || !session.auth) return {};
    const out = {};
    for (const key of ['primary', 'userId', 'loginName', 'browserId', 'nickname', 'autoLoginBlocked']) {
      if (String(session.owner[key] ?? '') !== String(session.auth[key] ?? '')) {
        out[key] = session.owner[key] ?? '';
      }
    }
    return out;
  }

  /** 吸收身份 Cookie（tianyi.dart:235-299）。 */
  async acceptCookies(response, sentOwner) {
    const session = this.zone.getStore();
    this.checkpoint();
    if (sentOwner != null && session.owner !== sentOwner) return;
    const updates = {};
    for (const header of response.setCookies()) {
      const parts = header.split(';');
      const pair = parts[0].trim();
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (!['COOKIE_LOGIN_USER', 'LOGIN_USER', 'JSESSIONID'].includes(name) || !value || /[\x00-\x20\x7f-\x9f]/.test(value)) {
        continue;
      }
      // SSO / 无关 host 的同名 Cookie 不升级进 API 会话
      const domain = parts.map((p) => p.trim()).find((p) => p.toLowerCase().startsWith('domain='));
      if (domain != null && !['cloud.189.cn', '189.cn'].includes(domain.slice(7).toLowerCase().replace(/^\./, ''))) {
        continue;
      }
      if (parts.some((p) => /^max-age\s*=\s*0$/i.test(p.trim()))) continue;
      updates[name] = value;
    }
    if (!Object.keys(updates).length) return;
    const pairs = cookiePairs(session.cookie);
    Object.assign(pairs, updates);
    const cookieOut = Object.entries(pairs)
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
    if (sentOwner != null) session.owner = { ...session.owner, primary: cookieOut };
    session.cookie = cookieOut;
  }

  // ───────── 请求（tianyi.dart:301-415）─────────

  /**
   * @param {string} method @param {string} url @param {Record<string, string>} headers
   * @param {Record<string, any>|null} credential
   * @param {{read?: boolean, body?: string, contentType?: string}} [options]
   */
  async uaSend(method, url, headers, credential, read = true, { body, contentType } = {}) {
    const { response } = await this.cloudUa.send(
      'tianyi',
      method,
      url,
      headers,
      (address, sent) =>
        http.request(method, address, {
          body,
          headers: sent,
          contentType,
          followRedirects: false,
        }),
      { credential, read },
    );
    return response;
  }

  /**
   * 门户 API（.action）。 @param {string} path
   * @param {{params?: Record<string, any>, method?: string, jsonBody?: boolean, public?: boolean,
   *          shareCookie?: string, extraHeaders?: Record<string, string>, renewSession?: boolean}} [options]
   */
  async api(path, { params = {}, method = 'GET', jsonBody = false, public: pub = false, shareCookie = '', extraHeaders = {}, renewSession = true } = {}) {
    for (let attempt = 0; ; attempt++) {
      this.checkpoint();
      const session = this.zone.getStore();
      const owner = session.owner;
      const sentCookie = session.cookie;
      const pairs = cookiePairs(pub ? '' : sentCookie);
      Object.assign(pairs, cookiePairs(shareCookie));
      const cookies = Object.entries(pairs)
        .map(([k, v]) => `${k}=${v}`)
        .join('; ');
      const url = query(`${ORIGIN}/api/${path}.action`, {
        ...(method === 'GET' ? params : {}),
        noCache: this.now() * 1000,
      });
      const headers = {
        Accept: 'application/json;charset=UTF-8',
        'Sign-Type': '1',
        'User-Agent': WEB_UA,
        Referer: `${ORIGIN}/web/`,
        Origin: ORIGIN,
        ...(!pub && session.browserId ? { 'Browser-Id': session.browserId } : {}),
        ...(cookies ? { Cookie: cookies } : {}),
        ...extraHeaders,
      };
      const body =
        method === 'GET' ? undefined : jsonBody ? JSON.stringify(params) : form(params);
      const contentType = method === 'GET' ? undefined : jsonBody ? 'application/json; charset=utf-8' : 'application/x-www-form-urlencoded; charset=utf-8';
      const send = () => this.uaSend(method, url, headers, owner, method === 'GET', { body, contentType });
      const response = await (path === 'open/batch/checkBatchTask' ? guarded(send) : send());
      let result;
      try {
        result = this.checked(response, {
          downloading: path === 'open/file/getFileDownloadUrl',
          optionalVideo: path === 'portal/getNewVlcVideoPlayUrl',
        });
      } catch (e) {
        if (!(e instanceof TianyiSessionExpired)) throw e;
        this.checkpoint();
        if (pub) throw new TianyiPublicLoginRequired();
        if (!renewSession || owner == null || !this.hasPassword(owner)) throw e;
        if (attempt > 0) {
          this.blockAutoLogin(owner, e);
          this.checkpoint();
          throw new LoginRequired(AUTO_FAILED_MESSAGE);
        }
        const renewed = await this.renew(owner, sentCookie);
        session.owner = renewed;
        session.cookie = renewed.primary;
        session.browserId = tianyiLogin.browserIdOf(renewed.browserId);
        continue;
      }
      this.checkpoint();
      if (!pub) await this.acceptCookies(response, owner);
      return result;
    }
  }

  /** @param {import('../core/http').HttpResult} response @param {{downloading?: boolean, optionalVideo?: boolean}} [options] */
  checked(response, { downloading = false, optionalVideo = false } = {}) {
    if (response.status === 401 || (response.status >= 300 && response.status < 400)) {
      throw new TianyiSessionExpired();
    }
    if (optionalVideo && TRANSIENT_STATUSES.has(response.status)) {
      throw new TianyiTransient(response.status);
    }
    const data = response.json;
    const code =
      ['errorCode', 'res_code', 'code'].map((k) => jStr(data, k)).find((v) => !TianyiDriver.okCode(v)) ?? '';
    if (SESSION_INVALID_CODES.has(code)) throw new TianyiSessionExpired();
    if (code === 'InvalidDeviceStatus') {
      throw new AppError('天翼要求设备安全验证，请在官方客户端完成验证后重新登录');
    }
    if (code === 'FileTooLarge' && (downloading || optionalVideo)) throw new TianyiFileTooLarge();
    const message = MESSAGE_MAP[code] ?? `天翼请求失败${/^[A-Za-z0-9_-]{1,64}$/.test(code) ? `（${code}）` : ''}`;
    requireThat(
      response.successful &&
        TianyiDriver.okCode(data.res_code) &&
        TianyiDriver.okCode(data.errorCode) &&
        TianyiDriver.okCode(data.code) &&
        (!('success' in data) || jBool(data, 'success') || optionalVideo),
      message,
    );
    return data;
  }

  static okCode(value) {
    return value == null || ['', '0', 'Success', 'success'].includes(String(value));
  }

  // ───────── 移动/家庭签名授权（tianyi.dart:417-565）─────────

  /** sessionKey 换 AccessToken（带缓存，按会话 Cookie 键控）。 */
  async getAccessToken() {
    this.checkpoint();
    const session = this.zone.getStore();
    const cached = this.accessToken;
    if (cached && cached.cookie === session.cookie) return cached.token;
    for (let attempt = 0; ; attempt++) {
      const info = await this.api(FAMILY_SESSION_PATH);
      const sessionKey = jStr(info, 'sessionKey');
      requireThat(
        typeof info.sessionKey === 'string' &&
          sessionKey.length > 0 &&
          sessionKey.length <= 4096 &&
          !/[\x00-\x20\x7f-\x9f]/.test(sessionKey),
        '天翼未返回有效登录会话，请重新登录',
      );
      const timestamp = `${this.now()}`;
      let result;
      try {
        result = await this.api(FAMILY_TOKEN_PATH, {
          params: { sessionKey },
          extraHeaders: {
            AppKey: FAMILY_APP_KEY,
            Timestamp: timestamp,
            Signature: accessSignature({ sessionKey, AppKey: FAMILY_APP_KEY, Timestamp: timestamp }),
          },
          // 续期后的 Cookie 需要先换新 sessionKey
          renewSession: false,
        });
      } catch (e) {
        if (!(e instanceof TianyiSessionExpired)) throw e;
        this.checkpoint();
        if (attempt > 0) throw e;
        continue;
      }
      this.checkpoint();
      const token = jStr(result, 'accessToken');
      requireThat(
        typeof result.accessToken === 'string' &&
          token.length > 0 &&
          token.length <= 8192 &&
          !/[\x00-\x20\x7f-\x9f]/.test(token),
        '天翼未返回有效访问授权，请重新登录后重试',
      );
      this.accessToken = { cookie: session.cookie, token };
      return token;
    }
  }

  /** 移动端签名 API（FileTooLarge 兜底路线与家庭云共用）。 */
  async tokenApi(path, params, { family = false } = {}) {
    for (let attempt = 0; ; attempt++) {
      const token = await this.getAccessToken();
      this.checkpoint();
      const timestamp = `${this.now()}`;
      const headers = {
        Accept: 'application/json;charset=UTF-8',
        AccessToken: token,
        Timestamp: timestamp,
        Signature: accessSignature({ ...params, AccessToken: token, Timestamp: timestamp }),
        'Sign-Type': '1',
        'User-Agent': family ? WEB_UA : MOBILE_UA,
        Referer: family ? `${ORIGIN}/web/` : `${H5_ORIGIN}/share.html`,
        Origin: family ? ORIGIN : H5_ORIGIN,
        ...(family ? {} : { 'X-Request-ID': newId().replaceAll('-', '') }),
      };
      const response = await this.uaSend('GET', query(`${OPEN_ORIGIN}/${path}.action`, params), headers, null, true);
      this.checkpoint();
      try {
        return this.checked(response, { downloading: true });
      } catch (e) {
        if (!(e instanceof TianyiSessionExpired)) throw e;
        // 并发请求可能已换掉过期令牌
        if (this.accessToken?.token === token) this.accessToken = null;
        if (attempt > 0) {
          throw new LoginRequired(family ? '天翼家庭云授权已失效，请重新登录' : '天翼下载授权已失效，请重新登录');
        }
      }
    }
  }

  // ───────── 自动重登（tianyi.dart:567-684）─────────

  async renew(expected, rejectedCookie) {
    this.checkpoint();
    const current = expected;
    if (String(current.autoLoginBlocked ?? '') === '1') throw new LoginRequired(AUTO_FAILED_MESSAGE);
    if (!this.hasPassword(current)) throw new TianyiSessionExpired();
    if (current.primary !== rejectedCookie) return current;
    const key = `${current.username}|${current.password}`;
    let shared = this.refreshing.get(key);
    if (!shared) {
      shared = this.performRenewal(current).finally(() => this.refreshing.delete(key));
      this.refreshing.set(key, shared);
    }
    return shared;
  }

  async performRenewal(owner) {
    try {
      const session = new tianyiLogin.TianyiLoginSession({ now: this.now, cloudUa: this.cloudUa });
      const cookie = await passwordLoginNonInteractive(session, owner.username, owner.password);
      const identity = await this.authenticateCookie(cookie);
      const previousId = String(owner.userId ?? '');
      requireThat(
        previousId
          ? identity.userId === previousId
          : Boolean(owner.loginName) && identity.loginName === owner.loginName,
        '天翼自动登录账号校验不一致，请重新登录',
      );
      return {
        ...owner,
        primary: cookie,
        userId: identity.userId,
        loginName: identity.loginName,
        browserId: '',
        nickname: identity.nickname,
      };
    } catch (e) {
      this.checkpoint();
      this.blockAutoLogin(owner, e);
      this.checkpoint();
      throw new LoginRequired(AUTO_FAILED_MESSAGE);
    }
  }

  blockAutoLogin(owner, _error) {
    owner.autoLoginBlocked = '1';
  }

  // ───────── 账号（tianyi.dart:686-798）─────────

  async identity() {
    const info = await this.api('open/user/getUserInfoForPortal');
    requireThat(
      jStr(info, 'loginName').trim().length > 0 || jStr(info, 'userId').trim().length > 0,
      '天翼未返回有效账号信息，请重新登录',
    );
    return info;
  }

  /** 凭据候选 Cookie 逐个试身份（loginIdentity）。 */
  async loginIdentity() {
    const session = this.zone.getStore();
    const candidates = [
      ...new Set([session.cookie, ...tianyiLogin.cookieCandidates((session.auth ?? {}).cookieCandidates)]),
    ].slice(0, tianyiLogin.MAX_COOKIE_CANDIDATES);
    for (let index = 0; index < candidates.length; index++) {
      this.checkpoint();
      session.cookie = candidates[index];
      try {
        return await this.identity();
      } catch (e) {
        if (!(e instanceof TianyiSessionExpired) || index === candidates.length - 1) throw e;
      }
    }
    throw new TianyiSessionExpired();
  }

  nicknameOf(info) {
    return ifEmpty(
      ifEmpty(jStr(jObj(info, 'userExtResp'), 'nickName').trim(), jStr(info, 'nickName').trim()),
      ifEmpty(jStr(info, 'loginName').trim(), '天翼用户'),
    );
  }

  async quotaOf(nickname) {
    const data = jObj(await this.api('portal/getUserSizeInfo', { params: { needClassification: true } }), 'cloudCapacityInfo');
    const total = tryInt(jStr(data, 'totalSize'));
    const used = tryInt(jStr(data, 'usedSize'));
    requireThat(total !== null && total > 0 && used !== null && used >= 0, '天翼未返回有效个人网盘容量，请重试');
    return { name: nickname, total, used };
  }

  /** 容量读取带 3 秒预算；超时不算登录失败（tianyi.dart:749-780）。 */
  async quotaWithTimeout(nickname) {
    let timer;
    try {
      return await Promise.race([
        this.quotaOf(nickname),
        new Promise((resolve, reject) => {
          timer = setTimeout(() => reject(new AppError('天翼容量读取超时')), this.loginQuotaTimeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** 新 Cookie 的身份（自动重登的账号一致性校验用）。 */
  authenticateCookie(cookie) {
    return this.run(
      { primary: cookie },
      async () => {
        const identity = await this.identity();
        return {
          userId: jStr(identity, 'userId').trim(),
          loginName: jStr(identity, 'loginName').trim(),
          nickname: this.nicknameOf(identity),
        };
      },
      { candidate: true },
    );
  }

  async authenticate(credential) {
    return this.run(
      credential,
      async () => {
        const identity = await this.loginIdentity();
        const nickname = this.nicknameOf(identity);
        let account;
        try {
          account = await this.quotaWithTimeout(nickname);
        } catch (e) {
          if (e instanceof LoginRequired) throw e;
          // 身份成功即可登录，容量故障不拦登录（wenxi 同语义）
          account = { name: nickname };
        }
        const session = this.zone.getStore();
        const credentials = { ...credential };
        delete credentials.cookieCandidates;
        credentials.primary = session.cookie;
        credentials.browserId = session.browserId;
        credentials.userId = jStr(identity, 'userId').trim();
        credentials.loginName = jStr(identity, 'loginName').trim();
        return { credentials, account };
      },
      { candidate: true },
    );
  }

  // ───────── 分享（tianyi.dart:883-1070）─────────

  /** @param {any} session */
  shareCookieOf(session) {
    const accessCode = String(session.metadata.accessCode ?? '');
    const shareId = String(session.metadata.shareId ?? '');
    return accessCode === '' ? '' : `share_${shareId}=${accessCode}`;
  }

  /** @param {any} session */
  validateShare(session) {
    requireThat(/^\d+$/.test(String(session.metadata.shareId ?? '')) && /^[A-Za-z0-9]*$/.test(String(session.metadata.accessCode ?? '')), '天翼分享凭证已缺失，请重新解析');
  }

  /**
   * 公开分享读：仅「要求登录」才用账号重试（_shareRead）。
   * @param {string} path @param {Record<string, any>|null} credential
   * @param {{params?: Record<string, any>, shareCookie?: string}} [options]
   */
  async shareRead(path, credential, { params = {}, shareCookie = '' } = {}) {
    try {
      return await this.api(path, { public: true, params, shareCookie });
    } catch (e) {
      if (!(e instanceof TianyiPublicLoginRequired) || credential == null) throw e;
      return this.run(credential, () => this.api(path, { params, shareCookie }), { fresh: true });
    }
  }

  /**
   * @param {string} code @param {string} accessCode @param {Record<string, any>|null} credential @param {string} url
   */
  async openShareIn(code, accessCode, credential, url) {
    requireThat(/^[A-Za-z0-9]+$/.test(code), '天翼分享链接缺少分享编号');
    requireThat(!accessCode || /^[A-Za-z0-9]{1,12}$/.test(accessCode), '天翼访问码格式无效');
    const info = await this.shareRead('open/share/getShareInfoByCodeV2', credential, { params: { shareCode: code } });
    const folder = flag(info.isFolder);
    requireThat(jStr(info, 'fileId').length > 0 && folder !== null, '天翼未返回有效分享文件信息');
    requireThat(!tianyiNeedsAccessCode(info) || accessCode.length > 0, '该天翼分享需要访问码，请补充后重新解析');
    let shareId = jStr(info, 'shareId');
    if (accessCode.length > 0 || !shareId) {
      shareId = jStr(
        await this.shareRead('open/share/checkAccessCode', credential, { params: { shareCode: code, accessCode } }),
        'shareId',
      );
    }
    requireThat(/^\d+$/.test(shareId), '天翼没有返回有效分享凭证，请确认访问码');
    return {
      mode: 'share',
      title: ifEmpty(jStr(info, 'fileName'), '天翼分享'),
      rootId: jStr(info, 'fileId'),
      sourceLink: { url, shareId: code, passcode: accessCode },
      metadata: {
        shareCode: code,
        shareId,
        shareMode: ifEmpty(jStr(info, 'shareMode'), '1'),
        accessCode,
        isFolder: `${folder}`,
      },
    };
  }

  /** @param {Record<string, any>} data @param {string} parent @param {boolean} folder */
  fileOf(data, parent, folder) {
    const id = ifEmpty(jStr(data, 'id'), jStr(data, 'fileId'));
    const name = ifEmpty(jStr(data, 'name'), jStr(data, 'fileName'));
    const size = folder ? 0 : tryInt(ifEmpty(jStr(data, 'size'), jStr(data, 'fileSize')));
    requireThat(id.length > 0 && name.length > 0 && size !== null && size >= 0, '天翼返回的文件信息不完整，请刷新列表');
    const md5 = jStr(data, 'md5').toLowerCase();
    return {
      id,
      name,
      displayName: null,
      size,
      isDirectory: folder,
      parentId: parent,
      token: '',
      modifiedAt: ifEmpty(jStr(data, 'lastOpTime'), jStr(data, 'createDate')),
      thumbnailUrl: ifEmpty(jStr(jObj(data, 'icon'), 'largeUrl'), jStr(jObj(data, 'icon'), 'smallUrl')),
      hashType: /^[0-9a-f]{32}$/.test(md5) ? 'md5' : null,
      hashValue: /^[0-9a-f]{32}$/.test(md5) ? md5 : null,
    };
  }

  /**
   * @param {any} session @param {string} parentId @param {Record<string, any>|null} credential
   */
  list(session, parentId, credential) {
    return this.run(
      session.mode === 'personal' ? this.required(credential) : null,
      async () => {
        const sharing = session.mode === 'share';
        if (sharing) this.validateShare(session);
        const parent = String(parentId ?? '') || session.rootId;
        const single = sharing && session.metadata.isFolder === 'false';
        requireThat(!single || parent === session.rootId, '单文件分享没有子目录');
        const files = [];
        const seen = new Set();
        for (let page = 1; page <= 200; page++) {
          const params = {
            pageNum: page,
            pageSize: PAGE_SIZE,
            iconOption: 5,
            orderBy: 'lastOpTime',
            descending: true,
            ...(sharing
              ? {
                  fileId: parent,
                  ...(single ? {} : { shareDirFileId: parent }),
                  isFolder: !single,
                  shareId: session.metadata.shareId,
                  shareMode: ifEmpty(jStr(session.metadata, 'shareMode'), '1'),
                  accessCode: session.metadata.accessCode,
                }
              : { folderId: parent, mediaType: 0 }),
          };
          const result = sharing
            ? await this.shareRead('open/share/listShareDir', credential, {
                params,
                shareCookie: this.shareCookieOf(session),
              })
            : await this.api('open/file/listFiles', { params });
          requireThat(
            result.fileListAO && typeof result.fileListAO === 'object' && !Array.isArray(result.fileListAO),
            '天翼未返回文件列表，请重试',
          );
          const data = asJson(result.fileListAO);
          const total = 'count' in data ? tryInt(data.count) : null;
          requireThat(!('count' in data) || (total !== null && total >= 0), '天翼文件数量无效');
          const pageFiles = [];
          for (const [key, folder] of [
            ['folderList', true],
            ['fileList', false],
          ]) {
            const items = data[key];
            requireThat(items == null || Array.isArray(items), '天翼文件列表格式错误');
            if (Array.isArray(items)) {
              for (const item of items) {
                requireThat(item && typeof item === 'object' && !Array.isArray(item), '天翼文件列表包含无效记录');
                pageFiles.push(this.fileOf(item, parent, folder));
              }
            }
          }
          requireThat(pageFiles.length > 0 || total === 0 || total === files.length, '天翼文件列表不完整，请刷新后重试');
          for (const file of pageFiles) {
            requireThat(!seen.has(file.id), '天翼返回重复分页，请刷新列表后重试');
            seen.add(file.id);
            files.push(file);
          }
          requireThat(files.length <= 10000, '天翼目录文件过多，请进入子目录后重试');
          if (single) {
            requireThat(
              files.length === 1 && !files[0].isDirectory && files[0].id === session.rootId,
              '天翼单文件分享内容已变化，请重新解析',
            );
            return files;
          }
          if ((total !== null && files.length >= total) || (total === null && pageFiles.length < PAGE_SIZE)) return files;
        }
        throw new AppError('天翼目录分页过多，请进入子目录后重试');
      },
      { fresh: session.mode === 'share' },
    );
  }

  // ───────── 取链（tianyi.dart:1256-1443）─────────

  /**
   * @param {any} file @param {{share?: any}} [options]
   */
  async fileDownload(file, { share = null } = {}) {
    const params = {
      fileId: file.id,
      // 官方分享客户端都用原始分享文件 ID 下载
      ...(share ? { dt: 1, shareId: share.metadata.shareId } : {}),
    };
    let result;
    try {
      result = await this.api('open/file/getFileDownloadUrl', {
        shareCookie: share ? this.shareCookieOf(share) : '',
        params,
      });
    } catch (e) {
      if (!(e instanceof TianyiFileTooLarge)) throw e;
      this.checkpoint();
      try {
        // wenxi tianyi.dart:1280 移动兜底传完整 params（分享场景含 dt/shareId）
        const mobile = await this.tokenApi('open/file/getFileDownloadUrl', params);
        return this.downloadSpec(file, jStr(mobile, 'fileDownloadUrl'), { mobile: true });
      } catch (e2) {
        if (!(e2 instanceof TianyiFileTooLarge)) throw e2;
        this.checkpoint();
        if (isVideo(file.name)) {
          const original = await withoutRetries(() => this.originalVideoDownload(file, share));
          if (original) return original;
        }
        throw e2;
      }
    }
    return this.downloadSpec(file, jStr(result, 'fileDownloadUrl'));
  }

  /** 原画视频兜底（可选；转码地址绝不能顶替原文件）。 */
  async originalVideoDownload(file, share) {
    try {
      const result = await this.api('portal/getNewVlcVideoPlayUrl', {
        shareCookie: share ? this.shareCookieOf(share) : '',
        params: {
          fileId: file.id,
          type: share ? 4 : 2,
          ...(share ? { shareId: share.metadata.shareId, ...(share.metadata.isFolder === 'true' ? { dt: 1 } : {}) } : {}),
        },
      });
      if ('success' in result && !jBool(result, 'success')) return null;
      const url = jStr(jObj(result, 'normal'), 'url');
      if (!url) return null;
      let spec;
      try {
        spec = this.downloadSpec(file, url);
      } catch {
        return null;
      }
      const pre = await http.peek(spec.url, spec.headers, { maxBytes: 512 });
      this.checkpoint();
      if (![200, 206].includes(pre.status)) return null;
      const contentType = pre.header('content-type').toLowerCase();
      if (
        contentType.includes('mpegurl') ||
        contentType.includes('text/html') ||
        contentType.includes('application/json') ||
        pre.body.trimStart().startsWith('#EXTM3U')
      ) {
        return null;
      }
      const range = /^bytes\s+0-\d+\/(\d+)$/i.exec(pre.header('content-range').trim());
      const length = pre.status === 206 ? tryInt(range?.[1]) : tryInt(pre.header('content-length'));
      if (file.size <= 0 || length !== file.size) return null;
      return spec;
    } catch (e) {
      this.checkpoint();
      if (e instanceof TianyiFileTooLarge || isTransient(e)) return null;
      throw e;
    }
  }

  /**
   * @param {any} file @param {string} address @param {{mobile?: boolean}} [options]
   */
  downloadSpec(file, address, { mobile = false } = {}) {
    // 家庭云响应会把 & 转义成 &amp;：只做这一处替换，保持签名查询字节原样
    let url = String(address ?? '').replaceAll('&amp;', '&');
    const uri = tianyiLogin.tryUrl(url);
    requireThat(
      uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username,
      '天翼未返回有效下载地址',
    );
    if (/^http:\/\/download\.cloud\.189\.cn(?=[/?#]|$)/i.test(url)) url = `https${url.slice(4)}`;
    return {
      url,
      fileName: file.name,
      expectedSize: file.size,
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
      guestDownload: false,
      expiresAt: null,
      cleanupToken: null,
      // 签名 CDN 直链不带网页登录 Cookie
      headers: {
        'User-Agent': mobile ? MOBILE_UA : WEB_UA,
        Referer: mobile ? `${H5_ORIGIN}/` : `${ORIGIN}/`,
      },
    };
  }

  /** @param {any} session @param {any} file */
  async downloadIn(session, file) {
    requireThat(!file.isDirectory && String(file.id ?? '').length > 0, '请选择有效的天翼文件');
    if (session.mode === 'personal') return this.fileDownload(file);
    this.validateShare(session);
    return this.fileDownload(file, { share: session });
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input?: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录天翼云盘', web: this.webLogin() };
      case 'password': {
        const username = String(input.username ?? '').trim();
        const password = String(input.password ?? '');
        requireThat(username.length > 0 && password.length > 0, '请输入天翼账号和密码');
        requireThat(username.length <= 254 && password.length <= 256, '账号或密码过长');
        data.username = username;
        data.password = password;
        data.login = new tianyiLogin.TianyiLoginSession({ now: this.now, cloudUa: this.cloudUa });
        await data.login.prepare();
        data.encryptedUser = data.login.encrypt(username);
        data.encryptedPassword = data.login.encrypt(password);
        const need = await data.login.post('oauth2/needcaptcha.do', {
          accountType: jStr(data.login.config, 'accountType'),
          userName: data.login.encrypt(
            jStr(data.login.config, 'accountType') === '01' ? username : `${username}${jStr(data.login.config, 'mailSuffix')}`,
          ),
          appKey: jStr(data.login.config, 'appKey'),
        });
        requireThat(need.successful && ['0', '1'].includes(need.body.trim()), '天翼验证码状态读取失败，请稍后重试');
        if (need.body.trim() === '1') return this.captchaStep(data);
        return this.passwordSubmit(data, null);
      }
      default:
        throw new AppError(`天翼不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input?: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web':
        return this.finishWeb(input, data);
      case 'password': {
        if (data.stage === 'captcha') {
          const gesture = parseGesture(input?.webResult?.value);
          requireThat(gesture != null, '请完成安全验证后重试');
          const proof = await this.captchaClient(data).verify(data.captcha, gesture);
          return this.passwordSubmit(data, proof);
        }
        if (data.stage === 'sms') {
          if (input?.resend) return this.sendSmsCodeStep(data);
          const code = String(input?.code ?? '');
          return this.smsVerifyStep(data, code);
        }
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
      }
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  captchaClient(data) {
    // 一次登录会话共用同一客户端（挑战一次性状态在客户端上，wenxi 同构造）
    if (data.captchaClient) return data.captchaClient;
    const client = new TianyiCaptchaClient({
      request: (uri) => data.login.request('GET', uri),
      referer: data.login.page.toString(),
      appId: jStr(data.login.config, 'appKey'),
      now: this.now,
      ...(this.captchaPack ? { packFn: this.captchaPack } : {}),
    });
    data.captchaClient = client;
    return client;
  }

  /** 滑块/点选验证：壳打开验证页（capture=script）采集手势轨迹。 */
  async captchaStep(data) {
    data.captcha = await this.captchaClient(data).load();
    data.stage = 'captcha';
    return {
      kind: 'web',
      message: '请完成天翼安全验证',
      web: {
        url: gesturePageUrl(data.captcha),
        allowedHosts: [],
        capture: 'script',
        script: GESTURE_SCRIPT,
        scriptIntervalMs: 250,
        userAgent: WEB_UA,
        desktopMode: false,
      },
    };
  }

  async passwordSubmit(data, proof) {
    const session = data.login;
    const result = session.json(
      await session.post('oauth2/loginSubmit.do', {
        ...session.loginFields,
        version: 'v2.0',
        apToken: '',
        userName: data.encryptedUser,
        epd: data.encryptedPassword,
        dynamicCheck: 'FALSE',
        ...(proof
          ? {
              captchaType: proof.type,
              captchaToken: proof.token,
              validateCode: proof.validate,
              smsValidateCode: proof.validate,
            }
          : {}),
      }),
    );
    const code = jInt(result, 'result', -99999);
    let target;
    if (code === 0) {
      target = jStr(result, 'toUrl');
    } else if ((code === -2 || code === -1101) && (data.attempts ?? 0) < 2) {
      data.attempts = (data.attempts ?? 0) + 1;
      return this.captchaStep(data);
    } else if (code === -133) {
      return this.smsStep(data, result);
    } else {
      throw new AppError(tianyiLogin.loginError(code));
    }
    return this.completeLogin(data, target);
  }

  async smsStep(data, result) {
    data.sms = {
      mobile: jStr(result, 'mobile'),
      showName: jStr(result, 'showName'),
      roma: jStr(result, 'romaSecondAuth') === 'true',
    };
    requireThat(
      data.sms.mobile.length > 0 && data.sms.mobile.length <= 8192,
      '天翼未返回有效短信验证信息，请重新登录',
    );
    await this.sendSmsCodeStep(data);
    data.stage = 'sms';
    const phoneHint = /^[+0-9*•· -]{3,40}$/.test(data.sms.showName) ? data.sms.showName : '当前账号绑定的手机号';
    return { kind: 'sms', mobile: phoneHint, expiresAt: this.now() + 600000 };
  }

  async sendSmsCodeStep(data) {
    const result = data.login.json(
      await data.login.post('oauth2/sendSmsCodeForSecondAuth.do', {
        mobile: data.sms.mobile,
        appKey: jStr(data.login.config, 'appKey'),
      }),
    );
    const code = jInt(result, 'result', -99999);
    requireThat(
      code === 0,
      code === 20104 || code === 51129
        ? '验证码发送次数过多，请稍后再试'
        : code === 20107
          ? '天翼账号绑定的手机号无效，请先在官方客户端检查'
          : code === -10320
            ? '天翼暂不支持此账号的短信验证，请在官方客户端检查账号'
            : tianyiLogin.loginError(code),
    );
    return { kind: 'sms', mobile: data.sms.showName || '当前账号绑定的手机号', expiresAt: this.now() + 600000, resend: true };
  }

  async smsVerifyStep(data, code) {
    requireThat(/^\d{4,8}$/.test(String(code).trim()), '请输入有效的短信验证码');
    const result = data.login.json(
      await data.login.post('oauth2/submitForSecondAuth.do', {
        ...data.login.loginFields,
        mobile: data.sms.mobile,
        userName: data.sms.roma ? data.username : data.login.encrypt(data.username),
        epd: data.login.encrypt(String(code).trim()),
      }),
    );
    const resultCode = jInt(result, 'result', -99999);
    requireThat(resultCode === 0, tianyiLogin.loginError(resultCode));
    const target = jStr(result, 'toUrl');
    requireThat(tianyiLogin.TianyiLoginSession.trusted(target), '天翼登录回调地址无效');
    return this.completeLogin(data, target);
  }

  /** 跟随 toUrl 落 Cookie，确认云盘登录态后校验身份（tianyi_login.dart:110-131）。 */
  async completeLogin(data, target) {
    requireThat(target.length > 0, '已取消登录');
    await data.login.follow(new URL(target));
    const cookie = data.login.cookies.header(new URL(tianyiLogin.IDENTITY_URL));
    requireThat(this.plausible(cookie), '天翼尚未返回有效云盘登录状态，请重新登录');
    return this.doneWith({
      primary: cookie,
      authType: 'passwordCookie',
      username: data.username,
      password: data.password,
    });
  }

  /** 网页登录采集结果 → 凭据（webResult.cookies + Browser-Id）。 */
  async finishWeb(input, data) {
    void data;
    const wr = input?.webResult ?? {};
    const cookies = typeof wr.cookies === 'string' ? wr.cookies : '';
    if (!cookies.trim()) {
      return { kind: 'web', message: '尚未检测到天翼网页登录 Cookie，请完成登录后重试', web: this.webLogin() };
    }
    let browserId = '';
    for (const [key, value] of Object.entries(wr.requestHeaders ?? {})) {
      if (key.toLowerCase() === 'browser-id') browserId = tianyiLogin.browserIdOf(value) || browserId;
    }
    if (!browserId && typeof wr.value === 'string' && wr.value.trim()) {
      browserId = tianyiLogin.browserIdOf(tianyiLogin.decode(wr.value).browserId);
    }
    const candidates = tianyiLogin.browserCookieCandidates([cookies]);
    const raw = tianyiLogin.encode(mergeCookies([cookies]), browserId, { candidates });
    requireThat(this.plausible(raw), '天翼尚未返回有效云盘登录状态，请重新登录');
    return this.doneWith(tianyiLogin.fields(raw));
  }

  async doneWith(fieldsData) {
    const bound = this.cloudUa.bindCredential('tianyi', fieldsData);
    const result = await this.authenticate(bound);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 服务接口 ─────────

  async probe({ auth }) {
    const result = await this.run(this.required(auth), async () => {
      const account = await this.quotaOf(this.nicknameOf(await this.identity()));
      return { ok: true, account };
    });
    return { ok: true, account: result.account, authPatch: result.authPatch ?? {} };
  }

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget(async (p) => {
      const base = 'https://cloud.189.cn/api/open/share';
      const headers = { 'Sign-Type': '1', Referer: 'https://cloud.189.cn/web/' };
      const shareId = this.shareId(item?.url ?? '');
      if (!shareId) return probe.STATE.UNSUPPORTED;
      const info = await p.json(query(`${base}/getShareInfoByCodeV2.action`, { shareCode: shareId }), { headers });
      const error = (data) => {
        for (const field of ['res_code', 'errorCode', 'code']) {
          if (!(field in data)) continue;
          const state = probe.error(data, {
            field,
            success: new Set(['', '0', 'Success', 'success']),
            locked: new Set(['AccessCodeError', 'ShareAccessCodeError', 'ShareAccessCodeNotMatch', 'NeedAccessCode']),
            invalid: new Set([
              'ShareNotFound',
              'ShareInfoNotFound',
              'ShareExpired',
              'ShareExpiredError',
              'ShareCanceled',
              'ShareAuditNotPass',
              'FileNotFound',
            ]),
          });
          if (state != null) return state;
        }
        return jInt(data, '_probe_http_status') >= 400 ? probe.STATE.UNKNOWN : null;
      };
      const failed = error(info);
      if (failed != null) return failed;
      const locked = tianyiNeedsAccessCode(info);
      if (locked && !(item.password ?? '').trim()) return probe.STATE.LOCKED;
      if ((item.password ?? '').trim()) {
        const verified = await p.json(
          query(`${base}/checkAccessCode.action`, { shareCode: shareId, accessCode: item.password ?? '' }),
          { headers },
        );
        const failed2 = error(verified);
        if (failed2 != null) return failed2;
        if (!jStr(verified, 'shareId')) return probe.STATE.UNKNOWN;
      }
      return jStr(info, 'fileId').length > 0 && jStr(info, 'fileName').length > 0
        ? probe.STATE.VALID
        : probe.STATE.UNKNOWN;
    });
  }

  async shareResolve({ url, password = '', auth = null }) {
    const code = this.shareId(url) ?? '';
    const accessCode = String(password ?? '').trim();
    const attempt = () =>
      this.run(null, async () => {
        const session = await this.openShareIn(code, accessCode, auth, url);
        const files = await this.list(session, session.rootId, auth);
        return { share: session, files };
      }, { fresh: true });
    try {
      return await attempt();
    } catch (e) {
      if (e instanceof TianyiPublicLoginRequired && auth != null) {
        return this.run(auth, async () => {
          const session = await this.openShareIn(code, accessCode, auth, url);
          const files = await this.list(session, session.rootId, auth);
          return { share: session, files };
        }, { fresh: true });
      }
      throw e;
    }
  }

  async shareList({ share, parent = '', auth = null }) {
    const files = await this.list(share, parent || share.rootId, auth);
    return { files, authPatch: {} };
  }

  async shareFileUrl({ share, file, auth, forPlayback = true }) {
    void forPlayback;
    return this.run(this.required(auth), () => this.downloadIn(share, file));
  }

  async personalList({ parent = '', auth }) {
    const session = { mode: 'personal', title: '我的天翼云盘', rootId: ROOT, metadata: {} };
    return this.run(this.required(auth), async () => ({
      files: await this.list(session, parent || session.rootId, auth),
    }));
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    void forPlayback;
    const session = { mode: 'personal', title: '我的天翼云盘', rootId: ROOT, metadata: {} };
    return this.run(this.required(auth), () => this.downloadIn(session, file));
  }
}

module.exports = {
  TianyiDriver,
  TianyiSessionExpired,
  TianyiPublicLoginRequired,
  TianyiFileTooLarge,
  tianyiNeedsAccessCode,
  accessSignature,
};
