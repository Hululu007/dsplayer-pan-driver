'use strict';
// 迅雷云盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/xunlei.dart       XunleiConnector（会话/刷新/分享/转存取链）
//   lib/data/providers/xunlei_login.dart XunleiLoginService（账号密码/短信登录）
//   lib/domain/xunlei_web_login.dart     网页登录目标与采集脚本
//   lib/data/resource_link_probe.dart    _xunlei（分享有效性检测，匿名）
// 无状态化：CredentialStore / RequestScope / vault 比对替换为「壳带 auth，驱动回 authPatch」；
// 请求地址、头、判据、重试与错误文案全部保留。
// 未移植：xunlei_kouling.dart 口令解析（任务书指明不做）、上传/删除/移动/重命名/建分享。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, jList, asJson, ifEmpty, query, form, newId } = require('../core/json');
const http = require('../core/http');
const { CloudBrowserUa } = require('../core/ua_pool');
const probe = require('../core/probe');
const { guarded } = require('../core/retry');
const { pathId, passcodeFromUrl, embeddedCode } = require('../core/links');
const webTokens = require('../core/web_tokens');
const login = require('./xunlei_login');

const BASE = 'https://api-pan.xunlei.com';
const AUTO_LOGIN_FAILURE_MESSAGE = '迅雷自动登录失败，请重新登录或完成安全验证';
// 临时转存目录名：wenxi 为「AsterLink临时转存_{uuid}」，按本服务改名（同夸克驱动口径）
const TEMP_PREFIX = 'DsPlayer临时转存_';

/** 迅雷分享的上级目录不在分享内（xunlei.dart:17-19）。 */
class XunleiShareParentUnavailable extends AppError {
  constructor(message) {
    super(message, { code: 'share_parent_unavailable' });
    this.name = 'XunleiShareParentUnavailable';
  }
}

/** 新旧凭据差异（只回变化的键，供壳写回）。 */
function changedKeys(before, after) {
  const patch = {};
  for (const [k, v] of Object.entries(after ?? {})) {
    if (String(before?.[k] ?? '') !== String(v ?? '')) patch[k] = v;
  }
  return patch;
}

const isTransient = (e) => e && (e.retryable === true || e.code === 'network' || e.code === 'timeout' || e.code === 'transient');

class XunleiDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.cloudUa = new CloudBrowserUa();
    /** 会话内就地更新的凭据与原 auth 的对应关系由 AsyncLocalStorage 传递 */
    this.zone = new (require('node:async_hooks').AsyncLocalStorage)();
    this.refreshTail = Promise.resolve();
    /** @type {Map<string, Promise<any>>} 密码自动重登去重 */
    this.passwordRefreshes = new Map();
    this.login = new login.XunleiLoginService({ now: this.now });
  }

  meta() {
    return {
      id: 'xunlei',
      label: '迅雷网盘',
      version: '0.1.0',
      loginModes: ['web', 'password', 'sms'],
      supportsShare: true,
      shareRequiresAccount: true,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/xunlei.dart',
          'lib/data/providers/xunlei_login.dart',
          'lib/data/providers/xunlei_protocol.dart',
          'lib/domain/xunlei_web_login.dart',
          'lib/domain/auth.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[xunlei]，auth.dart:841-851）。 */
  webLogin() {
    return {
      url: login.LOGIN_URL,
      allowedHosts: ['pan.xunlei.com', 'i.xunlei.com', 'xluser-ssl.xunlei.com'],
      // 采集脚本做了子键/验证码/设备 Cookie 合并，比直读 localStorage 更完整
      capture: 'script',
      script: login.READ_SCRIPT,
      scriptIntervalMs: 700,
      storageOrigins: [login.STORAGE_ORIGIN],
      storageKeys: [login.STORAGE_KEY],
      clearCookieDomains: [login.ACCOUNT_ORIGIN, 'https://xluser-ssl.xunlei.com'],
      userAgent: login.DESKTOP_UA,
      desktopMode: true,
    };
  }

  // ───────── 凭据 ─────────

  /** 直填凭据（web token JSON）→ 凭据字段（LoginCredentials.plausible/normalize/candidate）。 */
  plausible(raw) {
    return webTokens.plausible('xunlei', String(raw ?? ''));
  }

  normalize(raw) {
    const fields = webTokens.fields('xunlei', String(raw ?? '').trim());
    requireThat(Object.keys(fields).length > 0, '请在迅雷网页完成登录，或使用账号密码、短信登录');
    return fields;
  }

  shareId(url) {
    let uri = null;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    if (host !== 'xunlei.com' && !host.endsWith('.xunlei.com')) return null;
    return pathId(url, '/s/([A-Za-z0-9_-]+)');
  }

  // ───────── 会话（xunlei.dart:63-137）─────────

  field(credential, one, two) {
    return ifEmpty(String(credential?.[one] ?? '').trim(), String(credential?.[two] ?? '').trim());
  }

  webCredential(credential) {
    return this.field(credential, 'clientId', 'client_id') === login.WEB_CLIENT_ID && credential?.authType === 'webToken';
  }

  clientVersion(credential) {
    return this.webCredential(credential)
      ? login.WEB_VERSION
      : ifEmpty(this.field(credential, 'clientVersion', 'client_version'), login.VERSION);
  }

  /**
   * 建立本次操作会话：补齐设备标识（wenxi XunleiDevices.get 的凭据化形态）。
   * @param {Record<string, any>|null} auth
   */
  sessionOf(auth) {
    const credential = { ...(auth ?? {}) };
    const device = login.ensureDevice(credential);
    credential.deviceId = device.deviceId;
    if (!credential.peerId) credential.peerId = device.peerId;
    if (!credential.deviceSign) credential.deviceSign = device.deviceSign;
    const a = {
      credential,
      initial: { ...(auth ?? {}) },
      access: ifEmpty(this.field(credential, 'accessToken', 'access_token'), String(credential.primary ?? '')),
      refresh: ifEmpty(this.field(credential, 'refreshToken', 'refresh_token'), String(credential.secondary ?? '')),
      captcha: this.field(credential, 'captchaToken', 'captcha_token'),
      device: device.deviceId,
      clientId: this.field(credential, 'clientId', 'client_id'),
      clientSecret: this.field(credential, 'clientSecret', 'client_secret'),
      version: this.clientVersion(credential),
      passwordRenewed: false,
    };
    return a;
  }

  /** 就地应用新凭据（xunlei.dart:120-137 的 _useCredential）。 */
  useCredential(a, credential) {
    a.credential = credential;
    a.access = ifEmpty(this.field(credential, 'accessToken', 'access_token'), String(credential.primary ?? ''));
    a.refresh = ifEmpty(this.field(credential, 'refreshToken', 'refresh_token'), String(credential.secondary ?? ''));
    a.captcha = this.field(credential, 'captchaToken', 'captcha_token');
    a.device = ifEmpty(this.field(credential, 'deviceId', 'device_id'), a.device);
    a.clientId = this.field(credential, 'clientId', 'client_id');
    a.clientSecret = this.field(credential, 'clientSecret', 'client_secret');
    a.version = this.clientVersion(credential);
  }

  /** 刷新后的令牌写回会话凭据（xunlei.dart:362-389 persist 的无状态形态）。 */
  persist(a) {
    a.credential = {
      ...a.credential,
      primary: a.access,
      secondary: a.refresh,
      accessToken: a.access,
      refreshToken: a.refresh,
      deviceId: a.device,
      captchaToken: a.captcha,
      clientId: a.clientId,
      clientSecret: a.clientSecret,
      clientVersion: a.version,
    };
  }

  /** @param {Record<string, any>|null} auth @param {XunleiSession} a */
  authPatch(auth, a) {
    return changedKeys(auth ?? a.initial, a.credential);
  }

  /** @param {XunleiSession} a */
  checkBlocked(a) {
    if (String(a.credential.autoLoginBlocked ?? '') === '1') {
      throw new LoginRequired(AUTO_LOGIN_FAILURE_MESSAGE);
    }
  }

  /** 校验并建立已登录会话；JWT 过期前 60s 先续期（xunlei.dart:75-101）。 */
  async auth(auth) {
    requireThat(auth && typeof auth === 'object', '迅雷登录已过期，请重新登录');
    const a = this.sessionOf(auth);
    this.checkBlocked(a);
    const expiry = parseInt(String(login.jwt(a.access).exp ?? ''), 10) || 0;
    const nowSeconds = Math.floor(this.now() / 1000);
    if (!a.access || (expiry > 0 && expiry - nowSeconds <= 60)) {
      if (!(await this.refresh(a))) throw new LoginRequired('迅雷登录已过期，请重新登录');
    }
    return a;
  }

  /** 串行刷新闸（AsyncGate 等价物）：同账号并发刷新只跑一次。 */
  gate(action) {
    const result = this.refreshTail.then(action);
    this.refreshTail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /**
   * 刷新（xunlei.dart:221-231）：web 型 JSON / app 型 form；失败回退密码自动重登。
   * @param {XunleiSession} a @param {{passwordOnly?: boolean}} [options]
   */
  refresh(a, { passwordOnly = false } = {}) {
    const access = a.access;
    return this.gate(async () => {
      this.checkBlocked(a);
      if (a.access !== access) return true;
      if (!passwordOnly && (await this.refreshToken(a))) return true;
      return this.passwordRefresh(a);
    });
  }

  /** 用 refresh_token 续期（xunlei.dart:233-276）。 */
  async refreshToken(a) {
    const web = a.clientId === login.WEB_CLIENT_ID && a.credential.authType === 'webToken';
    if (!a.refresh || !a.clientId || (!web && !a.clientSecret)) return false;
    const body = {
      grant_type: 'refresh_token',
      client_id: a.clientId,
      ...(a.clientSecret ? { client_secret: a.clientSecret } : {}),
      refresh_token: a.refresh,
    };
    const url = `${login.AUTH_BASE}/v1/auth/token`;
    const response = web
      ? await http.postJson(url, body, {
          'X-Device-Id': a.device,
          'X-Client-Id': a.clientId,
          Origin: 'https://pan.xunlei.com',
          Referer: 'https://pan.xunlei.com/',
          'User-Agent': login.DESKTOP_UA,
        })
      : await http.postForm(url, form(body), { 'X-Device-Id': a.device });
    login.XunleiLoginService.checkAvailable(response);
    if (!response.successful) return false;
    let j = {};
    try {
      j = response.json;
    } catch {
      return false;
    }
    const access = ifEmpty(jStr(j, 'access_token'), jStr(j, 'accessToken'));
    if (!access || access === 'null') return false;
    a.access = access;
    a.refresh = ifEmpty(ifEmpty(jStr(j, 'refresh_token'), jStr(j, 'refreshToken')), a.refresh);
    this.persist(a);
    return true;
  }

  /** 存了密码时自动重登（xunlei.dart:278-343）。 */
  async passwordRefresh(a) {
    const credential = a.credential;
    const hasPassword =
      credential.authType === 'passwordToken' && String(credential.username ?? '').trim() && String(credential.password ?? '');
    if (a.passwordRenewed || !hasPassword) return false;
    const rejectedAccess = a.access;
    const key = `${credential.username}|${credential.password}`;
    const shared =
      this.passwordRefreshes.get(key) ??
      this.relogin(a, rejectedAccess).finally(() => this.passwordRefreshes.delete(key));
    this.passwordRefreshes.set(key, shared);
    return shared;
  }

  async relogin(a, rejectedAccess) {
    const sent = a.credential;
    try {
      const fields = await this.login.password(sent.username, sent.password, {
        deviceId: sent.deviceId,
        peerId: sent.peerId,
      });
      if (a.access !== rejectedAccess) return true;
      const previousId = ifEmpty(String(sent.userId ?? ''), String(login.jwt(rejectedAccess).sub ?? ''));
      const currentId = ifEmpty(String(fields.userId ?? ''), String(login.jwt(fields.primary).sub ?? ''));
      requireThat(previousId.length > 0 && currentId === previousId, '迅雷自动登录账号校验不一致，请重新登录');
      const replacement = {
        ...fields,
        username: sent.username,
        password: sent.password,
        authType: 'passwordToken',
        autoLoginBlocked: '',
        userId: currentId,
      };
      this.useCredential(a, replacement);
      a.passwordRenewed = true;
      return true;
    } catch (error) {
      this.checkBlocked(a);
      if (a.access !== rejectedAccess) return true;
      if (isTransient(error)) throw error;
      await this.blockAutoLogin(a);
      this.checkBlocked(a);
      if (a.access !== rejectedAccess) return true;
      throw new LoginRequired(AUTO_LOGIN_FAILURE_MESSAGE);
    }
  }

  /** 自动重登置阻（xunlei.dart:345-360）。 */
  async blockAutoLogin(a) {
    a.credential = { ...a.credential, autoLoginBlocked: '1' };
  }

  // ───────── 请求（xunlei.dart:139-219）─────────

  headers(a) {
    return {
      'User-Agent': this.webCredential(a.credential) ? login.DESKTOP_UA : login.PAN_UA,
      Authorization: `Bearer ${a.access}`,
      'X-Device-Id': a.device,
      'X-Client-Version': a.version,
      'Content-Type': 'application/json',
      Origin: 'https://pan.xunlei.com',
      Referer: 'https://pan.xunlei.com/',
      ...(a.captcha ? { 'X-Captcha-Token': a.captcha } : {}),
      ...(a.clientId ? { 'X-Client-Id': a.clientId } : {}),
    };
  }

  /** 云盘 API（3 次尝试：token 续期、验证码刷新各一次）。 */
  async pan(method, path, a, { body = undefined, params = {} } = {}) {
    const action = `${method}:${path}`;
    const url = Object.keys(params).length ? query(`${BASE}${path}`, params) : `${BASE}${path}`;
    let refreshed = false;
    let captchaRefreshed = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      this.checkBlocked(a);
      const sentAccess = a.access;
      const sentCaptcha = a.captcha;
      const { response: r } = await this.cloudUa.send(
        'xunlei',
        method,
        url,
        this.headers(a),
        (address, headers) =>
          // 读请求参与取链重试预算（wenxi RetryingJsonHttp；feijipan/wopan 同口径）
          method === 'GET'
            ? guarded(() =>
                http.request(method, address, {
                  body: body === undefined ? undefined : JSON.stringify(body),
                  headers,
                  contentType: 'application/json',
                }))
            : http.request(method, address, {
                body: body === undefined ? undefined : JSON.stringify(body),
                headers,
                contentType: 'application/json',
              }),
        { credential: a.credential, read: method === 'GET' },
      );
      let j = {};
      try {
        j = r.json;
      } catch (e) {
        if (r.status !== 401) throw e;
      }
      const error = jStr(j, 'error');
      const captchaRejected = error === 'captcha_invalid' || error === 'captcha_required';
      if (
        (r.status === 401 || error === 'unauthenticated') &&
        attempt < 2 &&
        (a.access !== sentAccess || (await this.refresh(a, { passwordOnly: refreshed })))
      ) {
        refreshed = true;
        await this.refreshCaptcha(a, action);
        continue;
      }
      if (captchaRejected && !captchaRefreshed && attempt < 2 && (a.captcha !== sentCaptcha || (await this.refreshCaptcha(a, action)))) {
        captchaRefreshed = true;
        continue;
      }
      if (r.status === 401 || error === 'unauthenticated' || captchaRejected) {
        if (a.passwordRenewed) await this.blockAutoLogin(a);
        throw new LoginRequired('迅雷登录已失效，请重新登录并完成验证');
      }
      const message = ifEmpty(
        ifEmpty(ifEmpty(jStr(j, 'error_description'), jStr(j, 'message')), error),
        `迅雷请求失败（HTTP ${r.status}）`,
      );
      if (path === '/drive/v1/share/detail' && r.status === 403 && error === 'permission_denied') {
        throw new XunleiShareParentUnavailable(message);
      }
      requireThat(
        r.successful && !error && jInt(j, 'error_code') === 0,
        error === 'captcha_invalid' ? `${message}；请重新登录迅雷账号` : message,
      );
      return j.data && typeof j.data === 'object' && !Array.isArray(j.data) ? j.data : asJson(j);
    }
    throw new LoginRequired('迅雷登录已过期，请重新登录');
  }

  /** 验证码令牌续期（xunlei.dart:391-455）。 */
  async refreshCaptcha(a, action) {
    const web = this.webCredential(a.credential);
    if (!web && (a.clientId !== login.CLIENT_ID || a.version !== login.VERSION)) return false;
    const timestamp = `${this.now()}`;
    try {
      const response = await http.postJson(
        `${login.AUTH_BASE}/v1/shield/captcha/init`,
        {
          client_id: a.clientId,
          device_id: a.device,
          action,
          captcha_token: a.captcha,
          ...(web ? {} : { redirect_uri: 'xlaccsdk01://xunlei.com/callback?state=harbor' }),
          meta: {
            client_version: a.version,
            package_name: web ? login.WEB_PACKAGE_NAME : login.PACKAGE_NAME,
            timestamp,
            captcha_sign: web ? login.webCaptchaSign(a.device, timestamp) : login.captchaSign(a.device, timestamp),
            user_id: ifEmpty(String(login.jwt(a.access).sub ?? ''), String(a.credential.userId ?? '')),
          },
        },
        {
          'User-Agent': web ? login.DESKTOP_UA : login.APP_UA,
          ...(web ? { Origin: 'https://pan.xunlei.com', Referer: 'https://pan.xunlei.com/' } : {}),
          Accept: 'application/json;charset=UTF-8',
          'X-Client-Id': a.clientId,
          'X-Device-Id': a.device,
          'X-Client-Version': a.version,
        },
      );
      login.XunleiLoginService.checkAvailable(response);
      let j = {};
      try {
        j = response.json;
      } catch {
        return false;
      }
      const token = jStr(j, 'captcha_token');
      if (!response.successful || !token || token === 'null' || jStr(j, 'url')) return false;
      a.captcha = token;
      this.persist(a);
      return true;
    } catch (error) {
      if (isTransient(error)) throw error;
      return false;
    }
  }

  // ───────── 账号（xunlei.dart:457-486）─────────

  async authenticate(credential) {
    const a = await this.auth(credential);
    const account = await this.accountOf(a);
    const browserUserAgent = this.cloudUa.selected('xunlei', a.credential);
    return { credentials: { ...a.credential, browserUserAgent }, account };
  }

  async accountOf(a) {
    const data = await this.pan('GET', '/drive/v1/about', a);
    const quota = jObj(data, 'quota');
    const used = parseInt(jStr(quota, 'usage'), 10);
    const total = parseInt(jStr(quota, 'limit'), 10);
    requireThat(Number.isFinite(used) && used >= 0 && Number.isFinite(total) && total > 0, '迅雷未返回有效容量，请重试');
    const token = login.jwt(a.access);
    const name = ifEmpty(
      ifEmpty(ifEmpty(ifEmpty(String(a.credential.nickname ?? ''), jStr(token, 'name')), jStr(token, 'nickname')), jStr(token, 'sub')),
      '迅雷用户',
    );
    return { name, used, total };
  }

  // ───────── 登录状态机 ─────────

  /**
   * @param {{mode: string, input?: any, data: Record<string, any>}} ctx
   */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录迅雷云盘', web: this.webLogin() };
      case 'password': {
        data.device = login.ensureDevice(data.device ?? {});
        data.username = String(input.username ?? '');
        data.password = String(input.password ?? '');
        return this.attemptPassword(data);
      }
      case 'sms': {
        data.device = login.ensureDevice(data.device ?? {});
        data.mobile = String(input.mobile ?? '');
        return this.sendSmsStep(data);
      }
      default:
        throw new AppError(`迅雷不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input?: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (data.stage === 'review') {
      // 壳确认「已完成验证」后重放上一次提交（wenxi 验证页返回后重试登录）
      requireThat(input?.webResult != null, '请完成安全验证后重试');
      return data.retry === 'sms' ? this.verifySmsStep(data, data.code) : this.attemptPassword(data);
    }
    switch (data.mode) {
      case 'web':
        return this.finishWeb(input, data);
      case 'sms': {
        if (input?.resend) return this.sendSmsStep(data);
        const code = String(input?.code ?? '');
        data.code = code;
        return this.verifySmsStep(data, code);
      }
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  /** 账号密码登录（失败遇安全验证转 web step）。 */
  async attemptPassword(data) {
    try {
      const fields = await this.login.password(data.username, data.password, data.device);
      // 记住密码（wenxi rememberPassword=true）：密码放凭据字段供自动重登
      return this.done(
        this.credentialWith(fields, { username: String(data.username).trim(), password: data.password, authType: 'passwordToken' }),
      );
    } catch (e) {
      if (e instanceof login.XunleiVerificationRequired) return this.verificationStep(data, e, 'password');
      throw e;
    }
  }

  /** 短信验证登录。 */
  async verifySmsStep(data, code) {
    try {
      const fields = await this.login.verifySms(data.challenge, code, data.device);
      return this.done(this.credentialWith(fields, {}));
    } catch (e) {
      if (e instanceof login.XunleiVerificationRequired) return this.verificationStep(data, e, 'sms');
      throw e;
    }
  }

  /** @param {Record<string, any>} fields @param {Record<string, string>} extra */
  credentialWith(fields, extra) {
    return { ...fields, ...extra };
  }

  /** 安全验证页（reviewurl + deviceid，wenxi XunleiVerificationPage）。 */
  verificationStep(data, e, retry) {
    requireThat(e.url, e.message);
    data.stage = 'review';
    data.retry = retry;
    return {
      kind: 'web',
      message: e.message,
      web: {
        url: login.withDeviceSign(e.url, login.deviceSign(data.device.deviceId)),
        allowedHosts: ['xunlei.com'],
        capture: 'manual',
        userAgent: login.DESKTOP_UA,
        desktopMode: true,
      },
    };
  }

  async sendSmsStep(data) {
    data.challenge = await this.login.sendSms(data.mobile, data.device);
    data.stage = 'sms-sent';
    const mobile = data.challenge.mobile;
    const masked = mobile.length >= 8 ? `${mobile.slice(0, 3)}****${mobile.slice(-4)}` : `${mobile.slice(0, 1)}****`;
    return { kind: 'sms', mobile: masked, expiresAt: this.now() + 600000, resend: true };
  }

  /** 网页登录：采集脚本返回的 token JSON → 凭据。 */
  async finishWeb(input, data) {
    const raw = input?.webResult?.value;
    let fields = {};
    if (typeof raw === 'string' && raw.trim()) fields = webTokens.fields('xunlei', raw);
    if (!Object.keys(fields).length) {
      return { kind: 'web', message: '尚未检测到迅雷网页登录凭据，请完成登录后重试', web: this.webLogin() };
    }
    // web 凭据缺设备标识时生成并持久化（wenxi 用 vault 设备）
    const device = login.ensureDevice({ deviceId: fields.deviceId, peerId: fields.peerId });
    fields.deviceId = device.deviceId;
    if (!fields.peerId) fields.peerId = device.peerId;
    if (!fields.deviceSign) fields.deviceSign = device.deviceSign;
    return this.done(fields);
  }

  /** 登录完成：打一次账号接口确认并带回容量（web 凭据会在此被 UA 池绑定身份）。 */
  async done(credentials) {
    const bound = this.cloudUa.bindCredential('xunlei', credentials);
    const result = await this.authenticate(bound);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 分享（xunlei.dart:488-632）─────────

  /**
   * @param {string} id @param {string} passcode @param {string} pageToken @param {XunleiSession} a
   */
  async sharePage(id, passcode, pageToken, a) {
    const data = await this.pan('GET', '/drive/v1/share', a, {
      params: {
        share_id: id,
        pass_code: passcode,
        limit: 100,
        page_token: pageToken,
        thumbnail_size: 'SIZE_LARGE',
      },
    });
    requireThat(
      !['PASS_CODE_EMPTY', 'PASS_CODE_NEED'].includes(jStr(data, 'share_status')),
      '该迅雷分享需要提取码',
    );
    requireThat(jStr(data, 'share_status') !== 'PASS_CODE_ERROR', '迅雷分享提取码错误');
    return data;
  }

  async openShareIn(a, link) {
    requireThat(link.shareId, '迅雷分享链接缺少分享 ID');
    const data = await this.sharePage(link.shareId, link.passcode ?? '', '', a);
    return {
      mode: 'share',
      title: ifEmpty(jStr(data, 'title'), '迅雷分享'),
      rootId: '',
      metadata: {
        shareId: link.shareId,
        passCode: link.passcode ?? '',
        passCodeToken: jStr(data, 'pass_code_token'),
      },
      sourceLink: link,
    };
  }

  /**
   * @param {Record<string, any>} data @param {string} parent @param {boolean} share
   */
  filesOf(data, parent, share) {
    requireThat(Array.isArray(data.files), '迅雷文件列表响应不完整，请刷新重试');
    return jList(data, 'files').map((j) => {
      requireThat(jStr(j, 'id').length > 0, '迅雷文件标识缺失，请刷新列表');
      const hashes = j.hash && typeof j.hash === 'object' ? asJson(j.hash) : jObj(j, 'hashes');
      const hashType = jStr(hashes, 'md5') ? 'md5' : jStr(hashes, 'sha1') ? 'sha1' : null;
      return {
        id: jStr(j, 'id'),
        name: jStr(j, 'name'),
        displayName: null,
        size: jInt(j, 'size'),
        isDirectory: jStr(j, 'kind') === 'drive#folder',
        // 分享响应可能暴露分享者自己目录的 parent_id（xunlei.dart:564）
        parentId: share ? parent : ifEmpty(jStr(j, 'parent_id'), parent),
        token: '',
        modifiedAt: jStr(j, 'modified_time'),
        thumbnailUrl: jStr(j, 'thumbnail_link'),
        hashType,
        hashValue: hashType === null ? null : jStr(hashes, hashType),
      };
    });
  }

  /**
   * @param {XunleiSession} a @param {any} session @param {string} parent
   */
  async listIn(a, session, parent) {
    const result = [];
    const seen = new Set();
    const pages = new Set();
    let pageToken = '';
    for (let page = 0; page < 100; page++) {
      const data =
        session.mode === 'share'
          ? !parent
            ? await this.sharePage(session.metadata.shareId, session.metadata.passCode, pageToken, a)
            : await this.pan('GET', '/drive/v1/share/detail', a, {
                params: {
                  share_id: session.metadata.shareId,
                  parent_id: parent,
                  pass_code_token: session.metadata.passCodeToken,
                  limit: 100,
                  page_token: pageToken,
                  thumbnail_size: 'SIZE_LARGE',
                },
              })
          : await this.pan('GET', '/drive/v1/files', a, {
              params: {
                parent_id: parent,
                page_token: pageToken,
                limit: 100,
                with_audit: true,
                filters: '{"trashed":{"eq":false}}',
              },
            });
      for (const f of this.filesOf(data, parent, session.mode === 'share')) {
        if (!seen.has(f.id)) {
          seen.add(f.id);
          result.push(f);
        }
      }
      pageToken = jStr(data, 'next_page_token');
      if (!pageToken || !pages.add(pageToken)) break;
      requireThat(page < 99, '目录文件过多，请缩小范围后重试');
    }
    return result;
  }

  /**
   * @param {any} session @param {string} parent @param {Record<string, any>|null} auth
   */
  async list(session, parent, auth) {
    requireThat(auth != null, '请先登录迅雷云盘');
    return this.listIn(await this.auth(auth), session, parent);
  }

  /** 转存（xunlei.dart:634-666）。 */
  async restore(session, selected, target, a) {
    const data = await this.pan('POST', '/drive/v1/share/restore', a, {
      body: {
        share_id: session.metadata.shareId,
        pass_code_token: session.metadata.passCodeToken,
        parent_id: target,
        ancestor_ids: [],
        file_ids: selected.map((f) => f.id),
        specify_parent_id: true,
      },
    });
    let mapping = {};
    try {
      mapping = JSON.parse(jStr(jObj(data, 'params'), 'trace_file_ids'));
    } catch {
      mapping = {};
    }
    const mapped = selected.map((f) => jStr(asJson(mapping), f.id)).filter((id) => id);
    const restored = mapped.length ? mapped : [jStr(data, 'file_id')].filter((id) => id);
    requireThat(restored.length === selected.length, '迅雷未确认全部文件的转存结果，请刷新目标目录确认');
    return restored;
  }

  /** 建目录（xunlei.dart:817-863）。 */
  async createFolderIn(a, parent, name) {
    const data = await this.pan('POST', '/drive/v1/files', a, {
      body: { kind: 'drive#folder', name, parent_id: parent, space: '' },
    });
    const wrapped = 'file' in data;
    const file = wrapped ? jObj(data, 'file') : data;
    const id = typeof file.id === 'string' ? file.id.trim() : '';
    requireThat(
      id.length > 0 &&
        id !== 'null' &&
        (!jStr(file, 'kind') || jStr(file, 'kind') === 'drive#folder') &&
        (wrapped || !(data.task && typeof data.task === 'object') || jStr(file, 'kind') === 'drive#folder'),
      '迅雷创建目录响应缺少有效文件夹 ID，请重试',
    );
    requireThat(
      (!jStr(file, 'phase') || jStr(file, 'phase') === 'PHASE_TYPE_COMPLETE') && jStr(jObj(data, 'task'), 'phase') !== 'PHASE_TYPE_ERROR',
      '迅雷文件夹尚未创建成功，请稍后重试',
    );
    requireThat(!('parent_id' in file) || jStr(file, 'parent_id') === parent, '迅雷返回的文件夹位置与请求不一致，请刷新网盘后重试');
    return { id, name: ifEmpty(jStr(file, 'name'), name) };
  }

  // ───────── 取链（xunlei.dart:668-746）─────────

  /**
   * @param {any} session @param {any} file @param {Record<string, any>|null} auth
   */
  async downloadIn(session, file, auth) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    requireThat(auth != null, '请先登录迅雷云盘');
    const a = await this.auth(auth);
    let id = file.id;
    let cleanup = null;
    try {
      if (session.mode === 'share') {
        const name = `${TEMP_PREFIX}${newId()}`;
        const directory = await this.createFolderIn(a, '', name);
        requireThat(directory.name === name, '迅雷返回的临时目录与请求不一致，请刷新网盘后重试');
        cleanup = {
          drive: 'xunlei',
          args: { credential: { ...a.credential }, folderId: directory.id, name },
        };
        cleanup.token = this.stageCleanup(cleanup) ?? undefined;
        const ids = await this.restore(session, [file], directory.id, a);
        requireThat(ids.length > 0, '迅雷转存完成后未返回新文件 ID');
        id = ids[0];
      }
      const data = await this.pan('GET', `/drive/v1/files/${encodeURIComponent(id)}`, a, {
        params: {
          _magic: 2021,
          usage: 'PLAY',
          thumbnail_size: 'SIZE_LARGE',
          with: ['hdr10', 'subtitle_files', 'task', 'public_share_tag'],
        },
      });
      const url = ifEmpty(jStr(jObj(jObj(data, 'links'), 'application/octet-stream'), 'url'), jStr(data, 'web_content_link'));
      requireThat(url.length > 0, '迅雷没有返回可用下载链接');
      let uri = null;
      try {
        uri = new URL(url);
      } catch {
        uri = null;
      }
      requireThat(uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username, '迅雷返回的下载地址无效');
      const size = jInt(data, 'size', file.size);
      requireThat(file.size <= 0 || size <= 0 || size === file.size, '迅雷返回的文件大小与所选文件不一致，请刷新列表');
      return {
        url,
        fileName: ifEmpty(jStr(data, 'name'), file.name),
        expectedSize: size > 0 ? size : file.size,
        // 直链自带签名，只带客户端 UA（xunlei.dart:740）
        headers: { 'User-Agent': login.APP_UA },
        checksumType: file.hashType ?? null,
        checksumValue: file.hashValue ?? null,
        guestDownload: false,
        expiresAt: null,
        cleanupToken: cleanup?.token ?? null,
        authPatch: this.authPatch(auth, a),
      };
    } catch (e) {
      const pending = cleanup;
      if (pending) {
        try {
          await this.runCleanup(pending);
        } catch {
          /* 已登记的清理会在下一个安全时机重试 */
        }
      }
      throw e;
    }
  }

  /** 该家专用清理：删除临时目录（xunlei.dart:865-876）。 */
  async runCleanup(args) {
    requireThat(jStr(args, 'folderId').length > 0, '迅雷临时目录标识无效');
    const a = await this.auth(args.credential);
    await this.pan('POST', '/drive/v1/files:batchDelete', a, { body: { ids: [jStr(args, 'folderId')], space: '' } });
  }

  // ───────── 服务接口 ─────────

  async probe({ auth }) {
    const result = await this.authenticate(auth);
    return { ok: true, account: result.account, authPatch: this.authPatch(auth, { credential: result.credentials, initial: auth }) };
  }

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget(async (p) => {
      const shareId = this.shareId(item?.url ?? '');
      if (!shareId) return probe.STATE.UNSUPPORTED;
      const value = await p.json(
        query(`${BASE}/drive/v1/share`, {
          share_id: shareId,
          pass_code: item.password ?? '',
          limit: 1,
        }),
        { headers: { Origin: 'https://pan.xunlei.com', Referer: 'https://pan.xunlei.com/' } },
      );
      const status = jStr(value, 'share_status');
      if (['PASS_CODE_EMPTY', 'PASS_CODE_ERROR', 'PASS_CODE_NEED'].includes(status)) return probe.STATE.LOCKED;
      if (['SENSITIVE_RESOURCE', 'DELETED', 'EXPIRED', 'CANCELLED', 'NOT_FOUND'].includes(status)) return probe.STATE.INVALID;
      const error = probe.error(value, { field: 'error_code', locked: new Set(['1004']) });
      if (error) return error;
      if (status !== 'OK') return probe.STATE.UNKNOWN;
      return probe.files(value.files);
    });
  }

  async shareResolve({ url, password = '', auth = null }) {
    requireThat(auth != null, '迅雷分享解析需要先登录');
    // wenxi 通用 LinkParser：URL query/hash 里的口令兜底（与 aliyun 等家同口径）
    const link = { url, shareId: this.shareId(url), passcode: password || passcodeFromUrl(url) || embeddedCode(url) || '' };
    requireThat(link.shareId, '迅雷分享链接缺少分享 ID');
    const a = await this.auth(auth);
    const session = await this.openShareIn(a, link);
    const files = await this.listIn(a, session, session.rootId);
    return { share: session, files, authPatch: this.authPatch(auth, a) };
  }

  async shareList({ share, parent = '', auth }) {
    const a = await this.auth(auth);
    const files = await this.listIn(a, share, parent || share.rootId);
    return { files, authPatch: this.authPatch(auth, a) };
  }

  async shareFileUrl({ share, file, auth, forPlayback = true }) {
    void forPlayback;
    return this.downloadIn(share, file, auth);
  }

  async personalList({ parent = '', auth }) {
    const a = await this.auth(auth);
    const session = { mode: 'personal', title: '我的迅雷云盘', rootId: '', metadata: {} };
    return { files: await this.listIn(a, session, parent ?? ''), authPatch: this.authPatch(auth, a) };
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    void forPlayback;
    const session = { mode: 'personal', title: '我的迅雷云盘', rootId: '', metadata: {} };
    return this.downloadIn(session, file, auth);
  }
}


module.exports = { XunleiDriver, XunleiShareParentUnavailable, TEMP_PREFIX, changedKeys };

