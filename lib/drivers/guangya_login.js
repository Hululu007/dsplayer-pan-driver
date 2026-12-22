'use strict';
// 光鸭登录协议（对应 wenxi lib/data/providers/guangya_login.dart 的
// GuangyaLoginProtocol / GuangyaCaptchaChallenge / GuangyaSmsLogin / GuangyaPasswordLogin）。
// 三种方式与官网一致：短信（先过 shield 验证）、账号密码（shield + signin）、网页登录直填
// credentials JSON。每次登录用独立设备号，绝不复用已保存账号。
// HTTP 一律经驱动的 CloudBrowserUa 通道发出（wenxi 用 browserHttp 包装）。

const { AppError, requireThat } = require('../core/errors');
const { jStr, jInt, newId } = require('../core/json');
const webTokens = require('../core/web_tokens');

const CLIENT_ID = 'aMe-8VSlkrbQXpUR';
const ORIGIN = 'https://account.guangyapan.com';
const WEB = 'https://www.guangyapan.com';
const DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ';
const USER_AGENT = `${DESKTOP}Chrome/131.0.0.0 Safari/537.36`;
const STORAGE_KEY = 'credentials_aMe-8VSlkrbQXpUR';

/** 网页登录 localStorage 读脚本（wenxi WebLoginTarget.readStorageScript 的 guangya 分支，原样移植）。 */
const READ_STORAGE_SCRIPT = `(() => {
  const prefix = "${STORAGE_KEY}";
  const sub = localStorage.getItem('current_sub');
  const raw = (sub && localStorage.getItem(prefix + '@' + sub)) || localStorage.getItem(prefix);
  if (!raw) return '';
  try {
    const data = JSON.parse(raw);
    data.device_id = localStorage.getItem('swangpan_web_device_id') || data.device_id;
    const sign = localStorage.getItem('deviceid');
    if (sign) data.device_sign = sign.replace(/['"]/g, '');
    return JSON.stringify(data);
  } catch (_) { return ''; }
})()`;

/**
 * 官方网页客户端的设备头组（对应 GuangyaLoginProtocol.deviceHeaders）。
 * @param {string} device @param {string} sign
 */
function deviceHeaders(device, sign) {
  return {
    'X-Client-Id': CLIENT_ID,
    'X-Client-Version': '0.0.1',
    'X-Device-Id': encodeURIComponent(accountDevice(device, sign)),
    'X-Device-Model': 'chrome%2F131.0.0.0',
    'X-Device-Name': 'PC-Chrome',
    ...(sign ? { 'X-Device-Sign': encodeURIComponent(sign) } : {}),
    'X-Os-Version': 'Win32',
    'X-Platform-Version': '1',
    'X-Protocol-Version': '301',
    'X-Sdk-Version': '9.1.3',
  };
}

/** 设备签名主体：X-Device-Sign 里点号后的前 32 位（对应 accountDevice）。 */
function accountDevice(device, sign) {
  const separator = String(sign).indexOf('.');
  return separator >= 0 && sign.length >= separator + 33 ? sign.substring(separator + 1, separator + 33) : device;
}

/** 新设备号与设备签名（wenxi 登录入口每次现造）。 */
function newDevice() {
  return { device: newId().replaceAll('-', ''), sign: `wdi10.${newId().replaceAll('-', '')}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` };
}

/** 账号输入归一：手机号补 +86 前缀（对应 GuangyaLoginProtocol.username）。 */
function normalizeUsername(value) {
  const text = String(value ?? '').trim();
  if (/^1[0-9]{10}$/.test(text)) return `+86 ${text}`;
  if (/^\+861[0-9]{10}$/.test(text)) return `+86 ${text.substring(3)}`;
  return text;
}

const validMobile = (value) => /^1[0-9]{10}$/.test(String(value).trim());

/** shield 返回了验证页地址：壳开 WebView 采集 captcha_token 后回传（对应 verifyCaptcha 分支）。 */
class NeedCaptcha extends AppError {
  constructor(url) {
    super('光鸭需要安全验证，请在登录页面继续', { code: 'need_captcha', extra: { url } });
    this.url = url;
    this.name = 'NeedCaptcha';
  }
}

/**
 * shield 验证页挑战（对应 GuangyaCaptchaChallenge）：壳打开 url，用户完成人机验证后
 * 页面跳到回调地址（含 captcha_token），由 tokenFromCallback 从回传 URL 里取令牌。
 */
class GuangyaCaptchaChallenge {
  /** @param {string} page shield 返回的验证页地址 */
  constructor(page) {
    this.state = newId();
    requireThat(trustedPage(page), '光鸭验证页面不可用，请切换网页登录');
    const parsed = new URL(page);
    parsed.searchParams.set('redirect_uri', CALLBACK);
    parsed.searchParams.set('state', this.state);
    this.url = parsed.toString();
  }

  /** @param {string} [value] 采集结束时的页面地址 @returns {string} */
  tokenFromCallback(value) {
    let uri = null;
    try {
      uri = new URL(String(value ?? ''));
    } catch {
      return '';
    }
    if (
      uri.protocol !== 'https:' ||
      uri.hostname !== 'www.guangyapan.com' ||
      (uri.port !== '' && uri.port !== '443') ||
      uri.username ||
      uri.pathname !== '/' ||
      uri.searchParams.get('asterlink_captcha') !== '1' ||
      uri.searchParams.get('state') !== this.state
    ) {
      return '';
    }
    const token = uri.searchParams.get('captcha_token') ?? '';
    return webTokens.validToken(token) ? token : '';
  }
}

const CALLBACK = `${WEB}/?asterlink_captcha=1`;

function trustedPage(value) {
  let uri = null;
  try {
    uri = new URL(String(value ?? ''));
  } catch {
    return false;
  }
  if (uri.protocol !== 'https:' || (uri.port !== '' && uri.port !== '443') || uri.username) return false;
  return ['guangyapan.com', 'xunlei.com'].some(
    (domain) => uri.hostname === domain || uri.hostname.endsWith(`.${domain}`),
  );
}

/** 登录接口业务错误（对应 _GuangyaSmsError）。 */
class GuangyaSmsError extends AppError {
  /**
   * @param {string} message @param {string} path @param {number} status @param {string} error
   */
  constructor(message, path, status, error) {
    super(message);
    this.name = 'GuangyaSmsError';
    this.path = path;
    this.status = status;
    this.error = error;
  }

  /** 只有「明确的新账号」才允许走注册回退（对应 unregistered）。 */
  get unregistered() {
    return this.path === '/v1/auth/signin' && this.status >= 400 && this.status < 500 && this.status !== 429 && this.error === 'user_not_found';
  }
}

/** shield 校验类错误文案（对应 _GuangyaSmsAttempt._request 的 switch）。 */
function attemptErrorMessage(path, error) {
  if (error === 'captcha_required' || error === 'captcha_invalid') return '光鸭安全验证未通过，请重试或切换网页登录';
  if (['invalid_verification_code', 'verification_code_invalid', 'verification_expired', 'invalid_verification_token'].includes(error)) {
    return '短信验证码错误或已过期，请重新获取';
  }
  return path.endsWith('/verification')
    ? '短信发送失败，请稍后重试或切换网页登录'
    : '光鸭短信验证失败，请检查验证码或切换网页登录';
}

/**
 * 一次登录尝试：独立设备号 + 全部请求走同一 HTTP 通道（对应 _GuangyaSmsAttempt）。
 * @param {(url: string, headers: Record<string, string>, body: string) => Promise<import('../core/http').HttpResult>} send
 */
class GuangyaLoginAttempt {
  /** @param {(url: string, headers: Record<string, string>, body: string) => Promise<import('../core/http').HttpResult>} send @param {{device: string, sign: string}} device */
  constructor(send, device) {
    this.send = send;
    this.device = device.device;
    this.sign = device.sign;
  }

  /** 登录协议请求头（wenxi _request 的固定组）。 */
  headers() {
    return {
      'User-Agent': USER_AGENT,
      Origin: WEB,
      Referer: `${WEB}/`,
      Accept: 'application/json, text/plain, */*',
      'Accept-Language': 'zh-CN',
      ...deviceHeaders(this.device, this.sign),
    };
  }

  /** @param {string} path @param {Record<string, unknown>} body @param {string} [captcha] X-Captcha-Token */
  async request(path, body, captcha = '') {
    const response = await this.send(`${ORIGIN}${path}`, {
      ...this.headers(),
      ...(captcha ? { 'X-Captcha-Token': captcha } : {}),
    }, JSON.stringify({ client_id: CLIENT_ID, ...body }));
    const data = response.json;
    if (!response.successful || jStr(data, 'error')) {
      throw new GuangyaSmsError(
        response.status === 429 || jStr(data, 'error') === 'too_many_requests'
          ? '验证码请求过于频繁，请稍后重试'
          : attemptErrorMessage(path, jStr(data, 'error')),
        path,
        response.status,
        jStr(data, 'error'),
      );
    }
    return data;
  }

  /**
   * 带 shield 前置的请求（对应 post）：mobile 非空时先取 shield 令牌，
   * 返回验证页地址时抛 NeedCaptcha 由驱动转 web step。
   * @param {string} path @param {Record<string, unknown>} body
   * @param {{mobile?: string|null}} [options]
   */
  async post(path, body, { mobile = null } = {}) {
    let captcha = '';
    if (mobile != null) {
      const shield = await this.request('/v1/shield/captcha/init', {
        action: `POST:${path}`,
        device_id: accountDevice(this.device, this.sign),
        captcha_token: '',
        meta: { phone_number: `+86 ${mobile}` },
      });
      captcha = jStr(shield, 'captcha_token');
      if (jStr(shield, 'url')) throw new NeedCaptcha(jStr(shield, 'url'));
      requireThat(webTokens.validToken(captcha), '光鸭安全验证凭据无效，请重试');
    }
    return this.request(path, body, captcha);
  }
}

/** 短信验证码：发送 → 校验 → 登录/注册（对应 GuangyaSmsLogin）。 */
class GuangyaSmsLogin {
  /**
   * 发送验证码（对应 sendSms）。
   * @param {GuangyaLoginAttempt} attempt @param {string} mobile @param {() => number} now
   */
  static async sendSms(attempt, mobile, now) {
    mobile = mobile.trim();
    requireThat(validMobile(mobile), '请输入正确的手机号');
    const data = await attempt.post('/v1/auth/verification', { phone_number: `+86 ${mobile}`, target: 'ANY' }, { mobile });
    requireThat(webTokens.validToken(jStr(data, 'verification_id')), '光鸭未返回短信验证信息，请稍后重试');
    const seconds = Math.min(Math.max(jInt(data, 'expires_in', 600), 1), 1800);
    const raw = data['is_user'];
    return {
      mobile,
      verificationId: jStr(data, 'verification_id'),
      isUser: raw === true || raw === 'true' || raw === 1 ? true : raw === false || raw === 'false' || raw === 0 ? false : null,
      device: attempt.device,
      sign: attempt.sign,
      expiresAt: now() + seconds * 1000,
    };
  }

  /**
   * 校验验证码，返回 verification_token（对应 sms 的 verify 步骤）。
   * @param {GuangyaLoginAttempt} attempt @param {any} challenge @param {string} code @param {() => number} now
   */
  static async verifyCode(attempt, challenge, code, now) {
    requireThat(now() < challenge.expiresAt, '短信验证码已过期，请重新获取');
    requireThat(/^[0-9]{4,8}$/.test(String(code).trim()), '请输入正确的短信验证码');
    const verification = await attempt.request('/v1/auth/verification/verify', {
      verification_id: challenge.verificationId,
      verification_code: String(code).trim(),
    });
    const token = jStr(verification, 'verification_token');
    requireThat(webTokens.validToken(token), '光鸭未返回有效验证凭据，请重新获取验证码');
    return token;
  }

  /** 短信登录/注册请求体（对应 authenticate 闭包）。 */
  static authBody(challenge, register, code, token) {
    return register
      ? {
          phone_number: `+86 ${challenge.mobile}`,
          name: `${challenge.mobile.substring(0, 3)}****${challenge.mobile.substring(7)}`,
          verification_code: String(code).trim(),
          verification_token: token,
        }
      : {
          username: `+86 ${challenge.mobile}`,
          verification_code: String(code).trim(),
          verification_token: token,
        };
  }

  /** 短信验证信息（captcha 恢复后补发，不再重复 shield init）。 */
  static async sendSmsResume(attempt, body, captcha, now, mobile) {
    const data = await attempt.request('/v1/auth/verification', body, captcha);
    requireThat(webTokens.validToken(jStr(data, 'verification_id')), '光鸭未返回短信验证信息，请稍后重试');
    const seconds = Math.min(Math.max(jInt(data, 'expires_in', 600), 1), 1800);
    const raw = data['is_user'];
    return {
      mobile,
      verificationId: jStr(data, 'verification_id'),
      isUser: raw === true || raw === 'true' || raw === 1 ? true : raw === false || raw === 'false' || raw === 0 ? false : null,
      device: attempt.device,
      sign: attempt.sign,
      expiresAt: now() + seconds * 1000,
    };
  }

  /** 登录响应 → 凭据字段（对应 sms 尾段的 WebTokens.fields）。 */
  static fields(data, challenge, now) {
    const seconds = jInt(data, 'expires_in');
    const fields = webTokens.fields(
      'guangya',
      JSON.stringify({
        ...data,
        device_id: challenge.device,
        device_sign: challenge.sign,
        ...(seconds > 0 && seconds <= 31536000 ? { expires_at: now() + seconds * 1000 } : {}),
      }),
    );
    requireThat(fields.accessToken && fields.refreshToken, '光鸭未返回完整登录凭据，请切换网页登录');
    return fields;
  }
}

/** 账号密码登录（对应 GuangyaPasswordLogin）。 */
class GuangyaPasswordLogin {
  /** @param {import('../core/http').HttpResult} response @param {Record<string, any>} data */
  static error(response, data) {
    if (response.status === 429 || jStr(data, 'error') === 'too_many_requests') {
      return '光鸭登录尝试过于频繁，请稍后重试';
    }
    const error = jStr(data, 'error');
    if (['invalid_password', 'invalid_account_or_password', 'invalid_credentials', 'unauthenticated', 'user_not_found'].includes(error)) {
      return '光鸭账号或密码不正确，请检查后重试';
    }
    if (['password_required', 'password_not_set'].includes(error)) return '该光鸭账号尚未设置密码，请切换网页登录';
    if (['verification_required', 'verification_code_required'].includes(error)) return '光鸭需要短信验证，请切换网页登录继续';
    if (['captcha_required', 'captcha_invalid'].includes(error)) return '光鸭安全验证未通过，请重试或切换网页登录';
    return '光鸭登录失败，请检查账号密码，或切换网页登录';
  }

  /**
   * shield 预检（对应 password 循环内的 init）。meta 键按账号形态选择。
   * @param {GuangyaLoginAttempt} attempt @param {string} account
   */
  static async init(attempt, account) {
    const response = await attempt.send(`${ORIGIN}/v1/shield/captcha/init`, attempt.headers(), JSON.stringify({
      client_id: CLIENT_ID,
      action: 'POST:/v1/auth/signin',
      device_id: accountDevice(attempt.device, attempt.sign),
      captcha_token: '',
      meta: { [account.startsWith('+') ? 'phone_number' : account.includes('@') ? 'email' : 'username']: account },
    }));
    const shield = response.json;
    requireThat(response.successful && !jStr(shield, 'error'), GuangyaPasswordLogin.error(response, shield));
    return shield;
  }

  /**
   * 提交账号密码（对应 signin 步骤）：与短信通道不同，这里用密码登录自己的错误映射，
   * 不经 GuangyaLoginAttempt.request 的短信文案。
   * @param {GuangyaLoginAttempt} attempt @param {string} account @param {string} password @param {string} captcha
   * @returns {Promise<{response: import('../core/http').HttpResult, data: Record<string, any>}>}
   */
  static async signIn(attempt, account, password, captcha) {
    const response = await attempt.send(`${ORIGIN}/v1/auth/signin`, {
      ...attempt.headers(),
      ...(captcha ? { 'X-Captcha-Token': captcha } : {}),
    }, JSON.stringify({ client_id: CLIENT_ID, username: account, password }));
    return { response, data: response.json };
  }

  /** 登录响应 → 凭据字段（与 wenxi 一致：附设备号与过期时间）。 */
  static fields(data, device, sign, now) {
    const expiry = jInt(data, 'expires_in');
    const fields = webTokens.fields(
      'guangya',
      JSON.stringify({
        ...data,
        device_id: device,
        device_sign: sign,
        ...(expiry > 0 && expiry <= 31536000 ? { expires_at: now() + expiry * 1000 } : {}),
      }),
    );
    requireThat(fields.accessToken && fields.refreshToken, '光鸭未返回完整登录凭据，请切换网页登录');
    return fields;
  }
}

/** 网页登录目标（wenxi WebLoginTarget.targets[guangya] + readStorageScript）。 */
function webLogin() {
  return {
    url: `${WEB}/#/oauth/login`,
    allowedHosts: ['www.guangyapan.com', 'account.guangyapan.com'],
    capture: 'script',
    script: READ_STORAGE_SCRIPT,
    scriptIntervalMs: 500,
    storageOrigins: [WEB],
    storageKeys: [STORAGE_KEY],
    userAgent: USER_AGENT,
    desktopMode: true,
    clearCookieDomains: [],
  };
}

module.exports = {
  CLIENT_ID,
  ORIGIN,
  WEB,
  USER_AGENT,
  STORAGE_KEY,
  READ_STORAGE_SCRIPT,
  deviceHeaders,
  accountDevice,
  newDevice,
  normalizeUsername,
  validMobile,
  GuangyaCaptchaChallenge,
  GuangyaSmsError,
  GuangyaLoginAttempt,
  NeedCaptcha,
  GuangyaSmsLogin,
  GuangyaPasswordLogin,
  webLogin,
};
