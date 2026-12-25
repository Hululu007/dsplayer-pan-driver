'use strict';
// 光鸭云盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/guangya.dart        GuangyaConnector（分享/列表/取链/转存/任务轮询）
//   lib/data/providers/guangya_login.dart  登录协议（实现在 guangya_login.js）
//   lib/data/resource_link_probe.dart      _guangya（分享有效性检测）
//   lib/domain/auth.dart                   WebLoginTarget[guangya] / LoginCredentials 相关分支
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore/TokenSessions 写回与 owner 版本比对，
// 替换为「壳每次请求带 auth，驱动就地更新，结束时 authPatch 回传」；请求地址、头、判据、
// 错误文案全部原样保留。临时转存目录名按本服务改为 DsPlayer临时转存_（wenxi 为 AsterLink）。
// 未移植：上传（guangya_upload.dart）、建分享、重命名/移动等写操作。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jBool, jObj, jList, objects, ifEmpty, tryInt, query, newId, sleep } = require('../core/json');
const http = require('../core/http');
const { checkedCloudUrl, cloudChecksum } = require('../core/token_session');
const webTokens = require('../core/web_tokens');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded } = require('../core/retry');
const links = require('../core/links');
const probe = require('../core/probe');
const login = require('./guangya_login');

const API = 'https://api.guangyapan.com';
const TEMP_ROOT = /^DsPlayer临时转存_[0-9a-f-]{36}$/;
const TASK_DELAY_MS = 750;
const WEB_ROOTS = new Set(['root', '0', '/', 'guangya_root']);

class GuangyaApiException extends AppError {
  /** @param {string} message @param {string} code */
  constructor(message, code) {
    super(message);
    this.name = 'GuangyaApiException';
    this.code = code;
  }
}

// ───────── 时间格式（personal_cloud.dart:5 personalCloudDate + cloud_file_time.dart，与 weiyun.js 同源完整版） ─────────

const two = (value) => String(value).padStart(2, '0');

/** @param {string} digits @param {number} precision */
function fractionalUnits(digits, precision) {
  return parseInt(String(digits ?? '').padEnd(precision, '0').slice(0, precision), 10) || 0;
}

/** @param {Date} date */
function isoLocal(date) {
  const base = `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} ${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
  return date.getMilliseconds() ? `${base}.${String(date.getMilliseconds()).padStart(3, '0')}` : base;
}

/** @param {Date} date */
function compactDate(date) {
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}`;
}

/** 光鸭返回的日期可能是紧凑数字或时间戳（秒/毫秒/微秒三档 + round-trip 校验）。 */
function personalCloudDate(value) {
  const raw = String(value ?? '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(raw)) return String(value ?? '');
  // 紧凑日期（8/14 位）优先于纯时间戳
  const compact = /^(\d{4})(\d{2})(\d{2})(?:(\d{2})(\d{2})(\d{2}))?$/.exec(raw);
  if (compact) {
    const year = parseInt(compact[1], 10);
    const parts = [2, 3, 4, 5, 6].map((i) => parseInt(compact[i] ?? '0', 10));
    if (year >= 1970 && year <= 9999 && parts[0] >= 1 && parts[0] <= 12 && parts[1] >= 1 && parts[1] <= 31 && parts[2] <= 23 && parts[3] <= 59 && parts[4] <= 59) {
      const date = new Date(year, parts[0] - 1, parts[1], parts[2], parts[3], parts[4]);
      if (date.getFullYear() === year && date.getMonth() + 1 === parts[0] && date.getDate() === parts[1]) {
        return raw.length === 8 ? compactDate(date) : isoLocal(date);
      }
    }
  }
  const numeric = /^(\d+)(?:\.(\d+))?$/.exec(raw);
  if (numeric) {
    const whole = parseInt(numeric[1], 10);
    const scale = whole < 100000000000 ? 1000000 : whole >= 100000000000000 ? 1 : 1000;
    const maximum = 253402214400000000;
    if (whole > Math.floor(maximum / scale)) return String(value ?? '');
    const microseconds = whole * scale + fractionalUnits(numeric[2] ?? '', scale === 1000000 ? 6 : 3);
    if (microseconds <= 0 || microseconds > maximum) return String(value ?? '');
    const date = new Date(microseconds / 1000);
    return raw.length === 8 ? compactDate(date) : isoLocal(date);
  }
  return String(value ?? '');
}

class GuangyaDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    // 测试注入点：任务轮询间隔（wenxi taskDelay 750ms）
    this.taskDelayMs = deps.taskDelayMs ?? TASK_DELAY_MS;
    this.sessions = new (require('../core/token_session').TokenSessions)({ key: 'guangya', shortName: '光鸭' }, { now: this.now });
    this.cloudUa = new CloudBrowserUa();
    this.publicDevice = newId().replaceAll('-', '');
  }

  meta() {
    return {
      id: 'guangya',
      label: '光鸭云盘',
      version: '0.1.0',
      loginModes: ['web', 'sms', 'password', 'token'],
      supportsShare: true,
      // 分享解析、检测与直链下载游客可用；code 207 的受限分享需登录转存
      shareRequiresAccount: false,
      downloadRequiresAccount: false,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/guangya.dart',
          'lib/data/providers/guangya_login.dart',
          'lib/data/resource_link_probe.dart',
          'lib/domain/auth.dart',
        ],
      },
    };
  }

  webLogin() {
    return login.webLogin();
  }

  // ───────── 凭据 ─────────

  plausible(raw) {
    return webTokens.plausible('guangya', String(raw ?? ''));
  }

  normalize(raw) {
    const value = String(raw ?? '').trim();
    requireThat(this.plausible(value), '请粘贴光鸭网页登录的 credentials JSON；仅填写 Access Token 时，过期后需重新登录');
    return value;
  }

  candidate(raw) {
    return webTokens.fields('guangya', this.normalize(raw));
  }

  /** 经 CloudBrowserUa 通道发请求（wenxi browserHttp：普通浏览器 UA 由池替换）。 */
  _send(method, url, headers, { body, read = false } = {}) {
    return this.cloudUa
      .send(
        'guangya',
        method,
        url,
        headers,
        (address, sent) =>
          read ? guarded(() => http.request(method, address, { body, headers: sent, followRedirects: false })) : http.request(method, address, { body, headers: sent, followRedirects: false }),
        // read 标志按 wenxi isReadRequest 口径直传（POST+read 也是读请求，
        // 403 浏览器拦截页可换 UA 重试；weiyun.js 同口径）
        { credential: this._credential ?? null, read },
      )
      .then(({ response }) => response);
  }

  /** @param {any} session @param {{account?: boolean}} [options] */
  _headers(session, { account = false } = {}) {
    const device = session ? ifEmpty(session.field('deviceId'), this.publicDevice) : this.publicDevice;
    const sign = session ? session.field('deviceSign') : '';
    const headers = {
      Accept: 'application/json, text/plain, */*',
      'Content-Type': 'application/json',
      'User-Agent': login.USER_AGENT,
      Origin: login.WEB,
      Referer: `${login.WEB}/`,
    };
    if (session && session.access) headers.Authorization = `Bearer ${session.access}`;
    if (account) Object.assign(headers, login.deviceHeaders(device, sign));
    else {
      const trace = newId().replaceAll('-', '');
      Object.assign(headers, {
        did: device,
        dt: '4',
        traceparent: `00-${trace}-${newId().replaceAll('-', '').substring(0, 16)}-01`,
      });
    }
    return headers;
  }

  /** @param {import('../core/http').HttpResult} response @param {Record<string, any>} data */
  _unauthorized(response, data) {
    return (
      response.status === 401 ||
      jInt(data, 'code') === 401 ||
      jStr(data, 'error') === 'unauthenticated' ||
      /access\s*token.*(?:invalid|expired)|accessToken.*(?:无效|过期)/i.test(ifEmpty(jStr(data, 'message'), jStr(data, 'msg')))
    );
  }

  /** @param {import('../core/http').HttpResult} response @param {Record<string, any>} data */
  _checked(response, data) {
    if (this._unauthorized(response, data)) {
      throw new LoginRequired('光鸭登录已过期，请重新网页登录');
    }
    const code = jStr(data, 'code');
    const success =
      response.successful && data.success !== false && !jStr(data, 'error') && (!code || code === '0');
    let message = ifEmpty(ifEmpty(jStr(data, 'msg'), jStr(data, 'message')), jStr(data, 'error_description'));
    if (!message) {
      message =
        {
          209: '光鸭分享提取码错误或缺失',
          200: '光鸭分享已取消、过期或不可访问',
          201: '光鸭分享已取消、过期或不可访问',
          202: '光鸭分享已取消、过期或不可访问',
          205: '光鸭分享下载受限，请在官网确认该分享的下载权限',
          206: '光鸭分享下载受限，请在官网确认该分享的下载权限',
          207: '光鸭分享下载受限，请在官网确认该分享的下载权限',
          504: '光鸭分享下载受限，请在官网确认该分享的下载权限',
          157: '光鸭网盘空间不足',
        }[code] ?? `光鸭请求失败（HTTP ${response.status}${code ? `，${code}` : ''}）`;
    }
    if (!success) throw new GuangyaApiException(message, code);
    const payload = data.data;
    return payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : data;
  }

  /** 会话续期（对应 _renew）：先刷新令牌，失败且有密码时自动重登。 */
  async _renew(session) {
    if (session.field('autoLoginBlocked') === '1') {
      throw new LoginRequired('光鸭自动登录需要验证，请重新登录');
    }
    try {
      await this._refreshToken(session);
    } catch (e) {
      if (!(e instanceof LoginRequired)) throw e;
      if (session.field('authType') !== 'passwordToken' || !session.field('username') || !session.field('password')) throw e;
      try {
        const candidate = await this.passwordCandidate(session.field('username'), session.field('password'), () => {});
        const verified = await this.authenticate(candidate);
        this.sessions.update(session, { ...verified.credentials, authType: 'passwordToken', autoLoginBlocked: '0' });
      } catch {
        this.sessions.update(session, { autoLoginBlocked: '1' });
        throw new LoginRequired('光鸭自动登录未完成，请重新登录并完成安全验证');
      }
    }
  }

  /**
   * 密码凭据自动重登（wenxi _renew 调 GuangyaPasswordLogin(http).password 的分支；
   * 无验证页回调——遇 shield 安全验证页直接抛，由 _renew 置 autoLoginBlocked）。
   * @param {string} username @param {string} password
   */
  async passwordCandidate(username, password) {
    const attempt = this._newAttempt();
    const account = login.normalizeUsername(username);
    for (let count = 0; count < 2; count++) {
      const shield = await login.GuangyaPasswordLogin.init(attempt, account);
      if (jStr(shield, 'url')) throw new AppError('光鸭需要安全验证，请在登录页面继续');
      const captcha = jStr(shield, 'captcha_token');
      requireThat(webTokens.validToken(captcha), '光鸭安全验证凭据无效，请重试');
      const { response, data: body } = await login.GuangyaPasswordLogin.signIn(attempt, account, password, captcha);
      if (count === 0 && ['captcha_required', 'captcha_invalid'].includes(jStr(body, 'error'))) continue;
      requireThat(response.successful && !jStr(body, 'error'), login.GuangyaPasswordLogin.error(response, body));
      return login.GuangyaPasswordLogin.fields(body, attempt.device, attempt.sign, this.now);
    }
    throw new AppError('光鸭安全验证失败，请切换网页登录');
  }

  /** 刷新令牌（对应 _refreshToken）。 */
  async _refreshToken(session) {
    const headers = this._headers(session, { account: true });
    delete headers.Authorization;
    headers['X-Action'] = '401';
    const response = await this._send('POST', `${login.ORIGIN}/v1/auth/token`, headers, {
      body: JSON.stringify({ client_id: login.CLIENT_ID, grant_type: 'refresh_token', refresh_token: session.refresh }),
    });
    if (response.status === 400 || response.status === 401) {
      throw new LoginRequired('光鸭登录凭据已失效，请重新网页登录');
    }
    const data = response.json;
    if (jStr(data, 'error') === 'invalid_grant') {
      throw new LoginRequired('光鸭登录凭据已失效，请重新网页登录');
    }
    this.sessions.update(session, this.sessions.refreshedFields(session, this._checked(response, data)));
  }

  /**
   * 带 401 重试的协议请求（对应 _post）。
   * @param {string} path
   * @param {Record<string, unknown>} body
   * @param {{session?: any, read?: boolean, account?: boolean, get?: boolean}} [options]
   */
  async _post(path, body, { session = null, read = false, account = false, get = false } = {}) {
    if (session) await this.sessions.fresh(session, (s) => this._renew(s));
    for (let attempt = 0; attempt < 2; attempt++) {
      const access = session?.access ?? '';
      const url = `${account ? login.ORIGIN : API}${path}`;
      const response = get
        ? await this._send('GET', url, this._headers(session, { account }), { read: true })
        : await this._send('POST', url, this._headers(session, { account }), { body: JSON.stringify(body), read });
      let data;
      try {
        data = response.json;
      } catch (e) {
        if (response.status !== 401) throw e;
        data = {};
      }
      if (this._unauthorized(response, data) && session && attempt === 0) {
        await this.sessions.fresh(session, (s) => this._renew(s), { force: true, rejectedAccess: access });
        continue;
      }
      return this._checked(response, data);
    }
    throw new LoginRequired('光鸭登录已失效，请重新网页登录');
  }

  /** 建立会话并补齐设备标识（对应 _session）。 */
  async _session(credential, { candidate = false } = {}) {
    const session = this.sessions.open(credential ?? {}, { candidate });
    const fields = {};
    if (!session.field('deviceId')) fields.deviceId = newId().replaceAll('-', '');
    if (!session.field('deviceSign')) fields.deviceSign = 'wdi10.' + newId().replaceAll('-', '') + 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';
    if (Object.keys(fields).length) this.sessions.update(session, fields);
    await this.sessions.fresh(session, (s) => this._renew(s));
    return session;
  }

  /** 账号信息（对应 _account）。 */
  async _account(session) {
    const me = await this._post('/v1/user/me', {}, { session, account: true, read: true, get: true });
    const user = ifEmpty(ifEmpty(jStr(me, 'sub'), jStr(me, 'user_id')), jStr(me, 'userId'));
    requireThat(user, '光鸭未返回有效账号信息，请重新登录');
    this.sessions.update(session, { userId: user });
    const assets = await this._post('/assets/v1/get_assets', {}, { session, read: true });
    const total = tryInt(jStr(assets, 'totalSpaceSize'));
    // 空账号的 protobuf 会省略零值字段
    const used = 'usedSpaceSize' in assets ? tryInt(jStr(assets, 'usedSpaceSize')) : 0;
    requireThat(total !== null && total >= 0 && used !== null && used >= 0, '光鸭未返回有效容量信息，请稍后刷新');
    return {
      name: ifEmpty(ifEmpty(ifEmpty(ifEmpty(ifEmpty(jStr(me, 'nickname'), jStr(me, 'nick_name')), jStr(me, 'name')), jStr(me, 'username')), session.field('nickname')), '光鸭用户'),
      used,
      total,
    };
  }

  /** 校验凭据并返回账号（对应 authenticate）。 */
  async authenticate(credential) {
    const session = await this._session(credential, { candidate: true });
    const account = await this._account(session);
    return { credentials: session.credential, account };
  }

  /** 新旧凭据差异（authPatch 只回变化的键）。 */
  static changedKeys(before, after) {
    const patch = {};
    for (const [k, v] of Object.entries(after ?? {})) {
      if (before?.[k] !== v) patch[k] = v;
    }
    return patch;
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录光鸭云盘', web: this.webLogin() };
      case 'token':
        return this._doneFromRaw(input.raw);
      case 'sms': {
        const mobile = String(input.mobile ?? '').trim();
        requireThat(login.validMobile(mobile), '请输入正确的手机号');
        data.mobile = mobile;
        data.attempt = this._newAttempt();
        return this._smsSend(data);
      }
      case 'password': {
        const username = String(input.username ?? '');
        const password = String(input.password ?? '');
        requireThat(username.trim() && password, '请输入光鸭账号和密码');
        data.username = username;
        data.password = password;
        data.attempt = this._newAttempt();
        data.attemptCount = 0;
        return this._passwordShield(data);
      }
      default:
        throw new AppError(`光鸭不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web':
        return this._finishWeb(input, data);
      case 'sms':
        return this._pollSms(input, data);
      case 'password':
        return this._pollPassword(input, data);
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  _newAttempt() {
    return new login.GuangyaLoginAttempt(
      (url, headers, body) => this._send('POST', url, headers, { body }),
      login.newDevice(),
    );
  }

  /** shield 验证页 → web step（壳采集回调 URL 里的 captcha_token）。 */
  _captchaStep(data, message = '请完成光鸭安全验证') {
    data.awaiting = 'captcha';
    return {
      kind: 'web',
      message,
      web: {
        url: data.captcha.url,
        allowedHosts: ['guangyapan.com', 'xunlei.com'],
        capture: 'manual',
        userAgent: this.cloudUa.selected('guangya', null),
      },
    };
  }

  /** @param {any} input @param {Record<string, any>} data @returns {string} captcha_token */
  _captchaToken(input, data) {
    const token = data.captcha.tokenFromCallback(input?.webResult?.url);
    requireThat(token, '已取消安全验证');
    return token;
  }

  /** 发送短信验证码（对应 sendSms；shield 要验证页时转 web step）。 */
  async _smsSend(data) {
    data.awaiting = null;
    try {
      data.challenge = await login.GuangyaSmsLogin.sendSms(data.attempt, data.mobile, this.now);
    } catch (e) {
      if (!(e instanceof login.NeedCaptcha)) throw e;
      data.captcha = new login.GuangyaCaptchaChallenge(e.url);
      data.resume = 'smsSend';
      data.smsBody = { phone_number: `+86 ${data.mobile}`, target: 'ANY' };
      return this._captchaStep(data, '请完成光鸭安全验证');
    }
    return this._smsStep(data);
  }

  _smsStep(data) {
    data.awaiting = 'code';
    const mobile = data.mobile;
    return {
      kind: 'sms',
      mobile: `${mobile.slice(0, 3)}****${mobile.slice(7)}`,
      expiresAt: data.challenge.expiresAt,
    };
  }

  async _pollSms(input, data) {
    if (data.awaiting === 'captcha') {
      const captcha = this._captchaToken(input, data);
      if (data.resume === 'smsSend') {
        data.awaiting = null;
        data.challenge = await login.GuangyaSmsLogin.sendSmsResume(data.attempt, data.smsBody, captcha, this.now, data.mobile);
        return this._smsStep(data);
      }
      return this._smsSignin(data, captcha, data.register === true);
    }
    const code = String(input.code ?? '').trim();
    data.code = code;
    data.verificationToken = await login.GuangyaSmsLogin.verifyCode(data.attempt, data.challenge, code, this.now);
    return this._smsSignin(data, '', false);
  }

  /** 短信登录/注册（对应 sms 的 signInOrRegister；登录可再要 shield 验证页）。 */
  async _smsSignin(data, captcha, register) {
    data.awaiting = null;
    const attempt = data.attempt;
    const path = register ? '/v1/auth/signup' : '/v1/auth/signin';
    const body = login.GuangyaSmsLogin.authBody(data.challenge, register, data.code, data.verificationToken);
    let result;
    try {
      result = captcha
        ? await attempt.request(`${login.ORIGIN}${path}`, body, captcha)
        : await attempt.post(path, body, { mobile: register ? null : data.challenge.mobile });
    } catch (e) {
      if (e instanceof login.NeedCaptcha) {
        data.captcha = new login.GuangyaCaptchaChallenge(e.url);
        data.resume = 'smsSignin';
        data.register = register;
        return this._captchaStep(data);
      }
      // 新的验证响应可能缺 is_user：只有明确的「账号不存在」才允许注册
      if (!(e instanceof login.GuangyaSmsError) || register || data.challenge.isUser != null || !e.unregistered) throw e;
      requireThat(this.now() < data.challenge.expiresAt, '短信验证码已过期，请重新获取');
      result = await attempt.request(`${login.ORIGIN}/v1/auth/signup`, login.GuangyaSmsLogin.authBody(data.challenge, true, data.code, data.verificationToken));
    }
    // wenxi guangya_login.dart:220-223：凭据附 username
    return this._done({ ...login.GuangyaSmsLogin.fields(result, data.challenge, this.now), username: data.challenge.mobile });
  }

  /**
   * 密码登录 shield 预检（对应 GuangyaPasswordLogin.password 的 init 段）。
   * @param {Record<string, any>} data
   */
  async _passwordShield(data) {
    const account = login.normalizeUsername(data.username);
    requireThat(account && data.password, '请输入光鸭账号和密码');
    requireThat(account.length <= 254 && data.password.length <= 256, '账号或密码过长');
    const shield = await login.GuangyaPasswordLogin.init(data.attempt, account);
    const captcha = jStr(shield, 'captcha_token');
    if (jStr(shield, 'url')) {
      data.captcha = new login.GuangyaCaptchaChallenge(jStr(shield, 'url'));
      data.resume = 'password';
      data.account = account;
      return this._captchaStep(data);
    }
    requireThat(webTokens.validToken(captcha), '光鸭安全验证凭据无效，请重试');
    return this._passwordSignin(data, captcha, account);
  }

  /** @param {Record<string, any>} data @param {string} captcha @param {string} account */
  async _passwordSignin(data, captcha, account) {
    data.awaiting = null;
    const { response, data: body } = await login.GuangyaPasswordLogin.signIn(data.attempt, account, data.password, captcha);
    if (data.attemptCount === 0 && ['captcha_required', 'captcha_invalid'].includes(jStr(body, 'error'))) {
      data.attemptCount = 1;
      return this._passwordShield(data);
    }
    requireThat(response.successful && !jStr(body, 'error'), login.GuangyaPasswordLogin.error(response, body));
    const fields = login.GuangyaPasswordLogin.fields(body, data.attempt.device, data.attempt.sign, this.now);
    return this._done({ ...fields, username: String(data.username).trim() });
  }

  async _pollPassword(input, data) {
    if (data.awaiting === 'captcha') {
      const captcha = this._captchaToken(input, data);
      if (data.resume === 'password') return this._passwordSignin(data, captcha, data.account);
      return this._passwordShield(data);
    }
    return this._passwordShield(data);
  }

  /** 直填 credentials JSON（手动提交 / token 模式）。 */
  async _doneFromRaw(raw) {
    const fields = this.candidate(raw);
    return this._done(fields);
  }

  /** 校验新凭据并完成登录（bindCredential 对应 wenxi AccountLoginService 的浏览器身份绑定）。 */
  async _done(credentials) {
    const result = await this.authenticate(credentials);
    return {
      kind: 'done',
      credentials: this.cloudUa.bindCredential('guangya', result.credentials),
      account: result.account,
    };
  }

  async _finishWeb(input, data) {
    const wr = input?.webResult ?? {};
    const raw = typeof wr.value === 'string' && wr.value.trim() ? wr.value : wr.storage?.[login.STORAGE_KEY];
    if (!raw) return { kind: 'web', message: '请在网页中登录光鸭云盘', web: this.webLogin() };
    const fields = webTokens.fields('guangya', String(raw));
    if (!Object.keys(fields).length) {
      throw new AppError('请粘贴光鸭网页登录的 credentials JSON；仅填写 Access Token 时，过期后需重新登录');
    }
    return this._done(fields);
  }

  // ───────── 账号 ─────────

  async probe({ auth }) {
    const session = await this._session(auth ?? {});
    const account = await this._account(session);
    return { ok: true, account, authPatch: GuangyaDriver.changedKeys(auth, session.credential) };
  }

  // ───────── 分享 ─────────

  /** @param {string} url */
  shareId(url) {
    let uri = null;
    try {
      uri = new URL(String(url ?? ''));
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username) return null;
    const host = uri.hostname.toLowerCase();
    if (host !== 'guangyapan.com' && !host.endsWith('.guangyapan.com')) return null;
    return links.pathId(url, '/s/([A-Za-z0-9_-]+)');
  }

  /** 分享访问令牌（对应 _shareAccess；匿名请求，不消耗账号）。 */
  async _shareAccess(share) {
    const id = ifEmpty(jStr(share.metadata, 'shareId'), share.sourceLink?.shareId ?? '');
    requireThat(id, '光鸭分享信息缺失，请重新解析');
    const data = await this._post('/userres/v1/get_share_access_token', {
      shareId: id,
      code: share.sourceLink?.passcode ?? share.metadata?.passcode ?? '',
    }, { read: true });
    const token = ifEmpty(jStr(data, 'accessToken'), jStr(data, 'access_token'));
    requireThat(token, '光鸭未返回分享凭据，请检查提取码');
    return token;
  }

  /**
   * 打开分享（对应 openShare）。
   * @param {{url: string, password?: string}} link
   * @param {Record<string, any>|null} auth
   */
  async openShare(link, auth) {
    const shareId = this.shareId(link.url);
    requireThat(shareId, '光鸭分享链接无效');
    const summary = await this._post('/userres/v1/get_share_summary', { shareId }, { read: true });
    const share = {
      mode: 'share',
      title: ifEmpty(ifEmpty(jStr(summary, 'title'), jStr(summary, 'shareName')), '光鸭分享'),
      rootId: 'root',
      metadata: { shareId, passcode: link.password ?? '' },
      sourceLink: { url: link.url, shareId, passcode: link.password ?? '' },
    };
    await this._shareAccess(share);
    return share;
  }

  /** 文件项归一（对应 GuangyaConnector.file 的静态映射）。 */
  static file(data, parent, { share = false } = {}) {
    const first = (names) => {
      for (const name of names) {
        if (jStr(data, name)) return jStr(data, name);
      }
      return '';
    };
    const id = first(['fileId', 'file_id', 'id', 'resId', 'resourceId']);
    const name = first(['fileName', 'name', 'filename', 'dirName', 'title']);
    const type = first(['type', 'fileType']).toLowerCase();
    const resType = first(['resType', 'res_type']);
    const directory =
      resType === '2' ||
      (resType !== '1' &&
        (['isDir', 'isdir', 'dir', 'isFolder', 'folder'].some((key) => jBool(data, key)) ||
          !!jStr(data, 'dirName') ||
          ['folder', 'dir', 'directory', '0'].includes(type) ||
          (!/\.[a-zA-Z0-9]{1,16}$/.test(name) && first(['dirType', 'dir_type']) === '1')));
    let checksum = cloudChecksum(first(['contentHashAlgorithm', 'content_hash_name']), first(['contentHash', 'content_hash']));
    for (const kind of ['sha1', 'md5', 'sha256']) {
      if (checksum[0]) break;
      checksum = cloudChecksum(kind, jStr(data, kind));
    }
    const modified = first(['updatedAt', 'updateAt', 'updated_at', 'updateTime', 'mtime', 'utime', 'createdAt', 'createTime', 'ctime']);
    requireThat(id && name, '光鸭返回的文件信息不完整');
    return {
      id,
      name,
      displayName: null,
      size: jInt(data, 'fileSize', jInt(data, 'size', jInt(data, 'file_size'))),
      isDirectory: directory,
      // 分享根目录可能暴露分享者的私有 parentId；只允许用列目录时的 folder 重开
      parentId: share ? parent : ifEmpty(first(['parentId', 'parentFileId', 'parent_id']), parent),
      token: '',
      modifiedAt: personalCloudDate(modified),
      thumbnailUrl: first(['thumbnail', 'thumbnailUrl', 'thumbnailURL', 'cover']),
      hashType: checksum[0],
      hashValue: checksum[1],
    };
  }

  /** @param {string} id */
  _parent(id) {
    return WEB_ROOTS.has(String(id)) ? '' : String(id ?? '');
  }

  /**
   * 列目录（对应 list：分享走游标分页，个人盘走 page 分页）。
   * @param {any} share @param {string} parentId @param {any} [session] 个人盘会话（null = 分享匿名）
   */
  async _list(share, parentId, session) {
    const share0 = share.mode === 'share';
    const token = share0 ? await this._shareAccess(share) : '';
    const result = [];
    const ids = new Set();
    const cursors = new Set();
    let cursor;
    for (let page = 0; page < 1000; page++) {
      const data = await this._post(share0 ? '/userres/v1/get_share_page_files_list' : '/userres/v1/file/get_file_list', {
        parentId: this._parent(parentId),
        pageSize: 100,
        orderBy: 0,
        sortType: 0,
        ...(share0 ? { accessToken: token } : {}),
        ...(share0 && cursor !== undefined ? { cursor } : {}),
        ...(share0 ? {} : { page }),
      }, { session: share0 ? null : session, read: true });
      const raw = data.list ?? data.items ?? data.files ?? data.records ?? data.content;
      if (raw === undefined && Object.keys(data).length === 0 && page === 0 && !share0) return [];
      requireThat(Array.isArray(raw), '光鸭未返回有效文件列表，请重试');
      const entries = objects(raw);
      requireThat(entries.length === raw.length, '光鸭文件列表包含无效项目，请重试');
      let added = 0;
      for (const item of entries) {
        const value = GuangyaDriver.file(item, parentId, { share: share0 });
        if (!ids.has(value.id)) {
          ids.add(value.id);
          result.push(value);
          added++;
        }
      }
      if (share0) {
        const nextText = jStr(data, 'cursor');
        const nextOffset = tryInt(nextText);
        // total 统计的是过滤后条目，网页端按页大小推进数字游标
        const more = 'hasMore' in data ? jBool(data, 'hasMore') : 'total' in data ? (nextOffset ?? result.length) < jInt(data, 'total') : entries.length >= 100 && !!nextText;
        if (!more) return result;
        requireThat(
          nextText && !cursors.has(nextText) && cursors.add(nextText) && (nextOffset !== null ? nextOffset > (tryInt(String(cursor ?? '')) ?? 0) : added > 0),
          '光鸭分享分页异常，请重试',
        );
        cursor = data.cursor;
      } else {
        const total = jInt(data, 'total', jInt(data, 'totalCount'));
        requireThat(entries.length > 0 || total <= result.length, '光鸭文件列表分页不完整，请刷新重试');
        if ((total > 0 && result.length >= total) || (total === 0 && entries.length < 100)) return result;
        requireThat(added > 0, '光鸭文件列表分页重复，请重试');
      }
    }
    throw new AppError('光鸭目录项目过多，请分目录打开');
  }

  async shareResolve({ url, password = '', auth = null }) {
    const share = await this.openShare({ url, password }, auth);
    const files = await this._list(share, share.rootId, null);
    return { share, files, authPatch: {} };
  }

  async shareList({ share, parent = '', auth = null }) {
    if (share.mode !== 'share' && !auth) {
      // wenxi guangya.dart:454：AccountLoginRequired
      throw new LoginRequired('请先登录光鸭云盘');
    }
    const session = share.mode === 'share' ? null : await this._session(auth ?? {});
    const files = await this._list(share, ifEmpty(String(parent ?? ''), share.rootId), session);
    return { files, authPatch: session ? GuangyaDriver.changedKeys(auth, session.credential) : {} };
  }

  // ───────── 取链 ─────────

  /**
   * 下载规格（对应 download 的直链段）。
   * @param {any} share @param {any} file @param {any} [session]
   */
  async _downloadSpec(share, file, session) {
    const isShare = share.mode === 'share';
    const data = await this._post(isShare ? '/userres/v1/get_share_download_url' : '/userres/v1/get_res_download_url', {
      fileId: file.id,
      ...(isShare ? { accessToken: await this._shareAccess(share) } : {}),
    }, { session, read: true });
    const url = ifEmpty(ifEmpty(ifEmpty(ifEmpty(ifEmpty(jStr(data, 'signedURL'), jStr(data, 'signedUrl')), jStr(data, 'downloadUrl')), jStr(data, 'download_url')), jStr(data, 'url')), jStr(data, 'cdnUrl'));
    return {
      url: checkedCloudUrl(url, '光鸭未返回有效下载地址，请确认下载权限'),
      fileName: file.name,
      expectedSize: file.size > 0 ? file.size : jInt(data, 'size'),
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
      headers: { 'User-Agent': login.USER_AGENT, Referer: `${login.WEB}/` },
    };
  }

  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    requireThat(!file.isDirectory && file.id, '请选择要下载的文件');
    const isShare = share.mode === 'share';
    if (!isShare && !auth) throw new LoginRequired('请先登录光鸭云盘');
    const session = auth ? await this._session(auth) : null;
    try {
      const spec = await this._downloadSpec(share, file, session);
      return GuangyaDriver.specOut(spec, session ? GuangyaDriver.changedKeys(auth, session.credential) : {});
    } catch (e) {
      // code 207 = 该分享必须转存后下载
      if (isShare && e instanceof GuangyaApiException && e.code === '207') {
        if (!session) throw new LoginRequired('该光鸭分享需登录并转存后下载，请先登录光鸭云盘');
        const spec = await this._shareDownload(share, file, session);
        return GuangyaDriver.specOut(spec, GuangyaDriver.changedKeys(auth, session.credential));
      }
      throw e;
    }
  }

  /** code 207 的临时转存取链（对应 _shareDownload）。 */
  async _shareDownload(share, source, session) {
    const personal = { mode: 'personal', rootId: 'root', title: '我的光鸭云盘', metadata: {} };
    const name = `DsPlayer临时转存_${newId()}`;
    const folder = await this._createDir(session, personal.rootId, name);
    const cleanup = { drive: 'guangya', args: { folderId: folder.id, name, auth: { ...session.credential } } };
    let staged = null;
    try {
      staged = this.stageCleanup(cleanup) ?? null;
      cleanup.token = staged ?? undefined;
      await this._saveShare(share, [source], folder.id, session);
      const copied = await this._waitCopied(personal, source, folder.id, session);
      const spec = await this._downloadSpec(personal, copied, session);
      return { ...spec, fileName: source.name, cleanup };
    } catch (e) {
      const pending = staged !== null ? cleanup : null;
      if (pending) {
        try {
          await this.runCleanup(pending.args);
        } catch {
          /* 已登记的清理会在下一个安全时机重试 */
        }
      } else {
        try {
          await this.deleteTemporaryFolder(personal, folder.id, name, session);
        } catch {
          /* 未登记过就尽快本地清掉 */
        }
      }
      throw e;
    }
  }

  /** 建目录（对应 createFolder 的协议段）。 */
  async _createDir(session, parent, name) {
    const data = await this._post('/userres/v1/file/create_dir', {
      parentId: this._parent(parent),
      dirName: name,
      failIfNameExist: true,
    }, { session });
    requireThat(ifEmpty(jStr(data, 'fileId'), jStr(data, 'id')) && jStr(data, 'resType') !== '1', '光鸭未创建文件夹，请检查是否存在同名文件');
    return GuangyaDriver.file({ ...data, fileName: ifEmpty(jStr(data, 'fileName'), name), resType: 2 }, parent);
  }

  /** 分享转存（对应 saveShare）。 */
  async _saveShare(share, files, target, session) {
    requireThat(share.mode === 'share', '请先打开分享链接');
    if (!files.length) return;
    const token = await this._shareAccess(share);
    await this._wait(await this._post('/userres/v1/restore_share', {
      accessToken: token,
      fileIds: files.map((f) => f.id),
      parentId: this._parent(target),
    }, { session }), session);
  }

  /** 任务轮询（对应 _wait）。 */
  async _wait(result, session) {
    const id = jStr(result, 'taskId');
    if (!id) return;
    for (let attempt = 0; attempt < 80; attempt++) {
      await sleep(this.taskDelayMs);
      const data = await this._post('/userres/v1/get_task_status', { taskId: id }, { session, read: true });
      const status = jInt(data, 'status', -1);
      const detail = jObj(data, 'detail');
      if (status === 2 || status === 3) {
        requireThat(status === 2 && jInt(detail, 'code') === 0, ifEmpty(jStr(detail, 'msg'), '光鸭文件操作失败，请刷新列表后重试'));
        return;
      }
      requireThat(status === 0 || status === 1, '光鸭返回的任务状态无效，请刷新列表确认');
    }
    throw new AppError('光鸭操作仍在处理中，请稍后刷新列表确认结果');
  }

  /** 等转存文件可见（对应 OperationStage.waitTransfer 段）。 */
  async _waitCopied(personal, source, folderId, session) {
    for (let attempt = 0; attempt < 30; attempt++) {
      const files = await this._list(personal, folderId, session);
      const matches = files.filter((f) => !f.isDirectory && f.name === source.name);
      requireThat(matches.length <= 1, '光鸭临时目录出现同名文件，无法确定下载目标');
      if (matches.length) {
        const file = matches[0];
        requireThat(source.size <= 0 || file.size === source.size, '光鸭转存文件大小不一致');
        requireThat(
          source.hashValue == null || file.hashValue == null || source.hashType !== file.hashType || source.hashValue === file.hashValue,
          '光鸭转存文件校验信息不一致',
        );
        return file;
      }
      await sleep(this.taskDelayMs);
    }
    throw new AppError('光鸭转存已提交，目标文件暂不可见，请稍后重试');
  }

  /** 临时目录删除（对应 deleteTemporaryFolder；runCleanup 的执行体）。 */
  async deleteTemporaryFolder(personal, id, name, session) {
    requireThat(this._parent(id) && TEMP_ROOT.test(name), '临时目录标识无效');
    const roots = await this._list(personal, personal.rootId, session);
    const folder = roots.find((f) => f.id === id) ?? null;
    if (!folder) return;
    requireThat(folder.isDirectory && folder.name === name, '临时目录已被修改，已保留目录，请在网盘中确认');
    await this._delete(session, [folder]);
  }

  /** @param {any} session @param {any[]} files */
  async _delete(session, files) {
    requireThat(files.every((f) => this._parent(f.id)), '不能删除网盘根目录');
    await this._wait(await this._post('/userres/v1/file/delete_file', { fileIds: files.map((f) => f.id) }, { session }), session);
  }

  /** 临时目录清理（契约 §六 B 形态）。 */
  async runCleanup(args) {
    const session = await this._session(args.auth ?? {});
    const personal = { mode: 'personal', rootId: 'root', title: '我的光鸭云盘', metadata: {} };
    let failed = null;
    try {
      await this.deleteTemporaryFolder(personal, args.folderId, args.name, session);
      return;
    } catch (e) {
      failed = e;
    }
    // 删除请求可能已到达但对端失联：目录已消失即视为成功
    const roots = await this._list(personal, personal.rootId, session);
    if (!roots.some((f) => f.id === args.folderId)) return;
    throw failed;
  }

  async personalList({ parent = 'root', auth }) {
    if (!auth) throw new LoginRequired('请先登录光鸭云盘'); // wenxi guangya.dart:454
    const session = await this._session(auth);
    const files = await this._list({ mode: 'personal', rootId: 'root' }, ifEmpty(String(parent ?? 'root'), 'root'), session);
    return { files, authPatch: GuangyaDriver.changedKeys(auth, session.credential) };
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    if (!auth) throw new LoginRequired('请先登录光鸭云盘'); // wenxi guangya.dart:540
    return this.shareFileUrl({ share: { mode: 'personal', rootId: 'root', metadata: {} }, file, auth, forPlayback });
  }

  // ───────── 分享有效性检测（对应 _guangya，匿名） ─────────

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    const shareId = this.shareId(item.url);
    if (!shareId) return probe.STATE.UNSUPPORTED;
    return probe.withBudget(async (http0) => {
      const headers = {
        Origin: login.WEB,
        Referer: `${login.WEB}/`,
        did: newId().replaceAll('-', ''),
        dt: '4',
      };
      const token = await http0.json(`${API}/userres/v1/get_share_access_token`, {
        body: { shareId, code: item.password ?? '' },
        headers,
      });
      let error = probe.error(token, { locked: new Set(['209']), invalid: new Set(['200', '201', '202']) });
      if (error) return error;
      const access = ifEmpty(jStr(jObj(token, 'data'), 'accessToken'), jStr(jObj(token, 'data'), 'access_token'));
      if (!access) return probe.STATE.UNKNOWN;
      const files = await http0.json(`${API}/userres/v1/get_share_page_files_list`, {
        body: { parentId: '', pageSize: 1, orderBy: 0, sortType: 0, accessToken: access },
        headers,
      });
      error = probe.error(files, { locked: new Set(['209']), invalid: new Set(['200', '201', '202']) });
      if (error) return error;
      const data = jObj(files, 'data');
      return probe.files(data.list ?? data.items ?? data.files ?? data.records ?? data.content, new Set(['fileId', 'file_id', 'id', 'resId', 'resourceId']));
    });
  }
}

/** DownloadSpec → 对外取链结果。 */
GuangyaDriver.specOut = (spec, authPatch) => ({
  url: spec.url,
  headers: spec.headers,
  fileName: spec.fileName ?? null,
  expectedSize: spec.expectedSize ?? null,
  checksumType: spec.checksumType ?? null,
  checksumValue: spec.checksumValue ?? null,
  guestDownload: false,
  // 直链无显式有效期：取链即用，失败重取
  expiresAt: null,
  cleanupToken: spec.cleanup?.token ?? null,
  authPatch,
});

module.exports = { GuangyaDriver, GuangyaApiException, personalCloudDate, TEMP_ROOT };
