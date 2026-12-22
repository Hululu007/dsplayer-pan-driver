'use strict';
// 迅雷登录协议。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/xunlei_protocol.dart   XunleiProtocol / XunleiDevice / XunleiDevices
//   lib/data/providers/xunlei_login.dart      XunleiLoginService / SmsChallenge
//   lib/domain/xunlei_web_login.dart          XunleiWebLogin（网页登录目标与采集脚本）
// 无状态化：XunleiDevices 的 vault secret（device_id / peer_id / device_sign）改为
// 存凭据字段（deviceId / peerId / deviceSign），缺失时生成并由 authPatch 带回。

const crypto = require('node:crypto');
const { AppError, requireThat } = require('../core/errors');
const { jStr, newId, ifEmpty } = require('../core/json');
const http = require('../core/http');
const { md5, sha1 } = require('../core/crypto');

const AUTH_BASE = 'https://xluser-ssl.xunlei.com';
const CLIENT_ID = 'Xp6vsxz_7IYVw2BB';
const CLIENT_SECRET = 'Xp6vsy4tN9toTVdMSpomVdXpRmES';
const VERSION = '8.31.0.9726';
const PACKAGE_NAME = 'com.xunlei.downloadprovider';
const WEB_VERSION = '1.93.9';
const WEB_PACKAGE_NAME = 'pan.xunlei.com';
const APP_UA =
  'ANDROID-com.xunlei.downloadprovider/8.31.0.9726 netWorkType/5G appid/40 deviceName/Xiaomi_M2004j7ac deviceModel/M2004J7AC OSVersion/12 protocolVersion/301 platformVersion/10 sdkVersion/512000 Oauth2Client/0.9 (Linux 4_14_186-perf-gddfs8vbb238b) (JAVA 0)';
// 云盘 API 用的短 UA（非 web 凭据），xunlei.dart:61
const PAN_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// ── XunleiWebLogin（xunlei_web_login.dart）──
const WEB_CLIENT_ID = 'Xqp0kJBXWhwaTpB6';
const STORAGE_KEY = `credentials_${WEB_CLIENT_ID}`;
const STORAGE_ORIGIN = 'https://pan.xunlei.com';
const ACCOUNT_ORIGIN = 'https://i.xunlei.com';
const ACCOUNT_CLIENT_ID = 'XW5SkOhLDjnOZP7J';
// 账号中心入口：云盘内嵌页缺小米入口，账号中心暴露全部官方渠道（xunlei_web_login.dart:8-12）
const LOGIN_URL = `${ACCOUNT_ORIGIN}/center/account/personal/login/?redirect_url=https%3A%2F%2Fpan.xunlei.com%2F`;

/** 网页登录采集脚本（XunleiWebLogin.readScript 原样）：读 credentials_ 键（含 @sub 子键）、
 *  并入未过期的 captcha 与 deviceid Cookie。 */
const READ_SCRIPT = String.raw`(() => {
    try {
      const prefix = 'credentials_Xqp0kJBXWhwaTpB6';
      const sub = localStorage.getItem('current_sub');
      const raw = sub ? localStorage.getItem(prefix + '@' + sub) : localStorage.getItem(prefix);
      if (!raw) return '';
      const data = JSON.parse(raw);
      if (!data || typeof data !== 'object' || Array.isArray(data)) return '';
      if (sub && data.sub && String(data.sub) !== sub) return '';
      try {
        const captcha = JSON.parse(localStorage.getItem('captcha_Xqp0kJBXWhwaTpB6') || '{}');
        if (captcha && captcha.token && Date.parse(captcha.expires_at) > Date.now()) data.captcha_token = captcha.token;
      } catch (_) {}
      try {
        const cookie = document.cookie.split(';').map(s => s.trim()).find(s => s.startsWith('deviceid='));
        if (cookie) {
          const device = decodeURIComponent(cookie.slice(9));
          data.device_id = device.includes('.') && device.length > 32 ? device.split('.')[1].slice(0, 32) : device;
        }
      } catch (_) {}
      return JSON.stringify(data);
    } catch (_) { return ''; }
  })()`;

// ── 签名链（xunlei_protocol.dart）──
const SALTS = [
  '9uJNVj/wLmdwKrJaVj/omlQ',
  'Oz64Lp0GigmChHMf/6TNfxx7O9PyopcczMsnf',
  'Eb+L7Ce+Ej48u',
  'jKY0',
  'ASr0zCl6v8W4aidjPK5KHd1Lq3t+vBFf41dqv5+fnOd',
  'wQlozdg6r1qxh0eRmt3QgNXOvSZO6q/GXK',
  'gmirk+ciAvIgA/cxUUCema47jr/YToixTT+Q6O',
  '5IiCoM9B1/788ntB',
  'P07JH0h6qoM6TSUAK2aL9T5s2QBVeY9JWvalf',
  '+oK0AN',
];
const WEB_SALTS = [
  'nSRZ+dnDOmo6D1T2nSKYP2qJ',
  'IYXEGQcnn9EPsfbBGN7mOTeo',
  'KsNB42qr58JR7sZw/ZJpH+cy2',
  'GxVMxHYFNwWCjtPE',
  '+QoEaqp',
  'hsCZLjlslE/6v6uziIzGCnw7mL',
  '1X5EmnTRduq9YHHJrna',
  'vtWp5chbRbIiVvNn+l',
  'Zfk0F',
  'l',
  'Wj+LeMfybKPoZep3m6T3k',
  'lybzZGLYzhgBwM3CDO',
  '7oNGgod8jui69+Z',
  'pGW',
  '+gjRQKugSO3PXtWKa31cYZKI+z',
];

/** div101.{id}{md5(sha1(id + packageName + 4034a0…))}（xunlei_protocol.dart:30-31） */
function deviceSign(id) {
  return `div101.${id}${md5(sha1(`${id}${PACKAGE_NAME}4034a062aaa22f906fca4fefe9fb3a3021`))}`;
}

/** 客户端验证码签名：10 轮 md5 盐链（xunlei_protocol.dart:32-38）。 */
function captchaSign(id, timestamp) {
  let digest = `${CLIENT_ID}${VERSION}${PACKAGE_NAME}${id}${timestamp}`;
  for (const salt of SALTS) digest = md5(`${digest}${salt}`);
  return `1.${digest}`;
}

/** web 端 qrImg 签名链（version 1.93.9，xunlei_protocol.dart:42-65）。 */
function webCaptchaSign(id, timestamp) {
  let digest = `${WEB_CLIENT_ID}${WEB_VERSION}${WEB_PACKAGE_NAME}${id}${timestamp}`;
  for (const salt of WEB_SALTS) digest = md5(`${digest}${salt}`);
  return `1.${digest}`;
}

/** https、无用户信息、443 端口、xunlei.com 及子域（xunlei_protocol.dart:67-74）。 */
function trustedPage(value) {
  let uri = null;
  try {
    uri = new URL(String(value ?? ''));
  } catch {
    uri = null;
  }
  return (
    uri != null &&
    uri.protocol === 'https:' &&
    uri.username === '' &&
    uri.password === '' &&
    (!uri.port || uri.port === '443') &&
    (uri.hostname === 'xunlei.com' || uri.hostname.endsWith('.xunlei.com'))
  );
}

/** xlaccsdk01://xunlei.com/callback（xunlei_protocol.dart:76-84）。 */
function trustedCallback(value) {
  let uri = null;
  try {
    uri = new URL(String(value ?? ''));
  } catch {
    uri = null;
  }
  return uri != null && uri.protocol === 'xlaccsdk01:' && uri.hostname === 'xunlei.com' && uri.pathname === '/callback' && !uri.port;
}

/** 安全验证页附加 deviceid（xunlei_protocol.dart:86-95）。 */
function withDeviceSign(url, sign) {
  requireThat(trustedPage(url) && String(sign).startsWith('div101.') && String(sign).length === 71, '无法打开此验证页面');
  const uri = new URL(url);
  uri.searchParams.set('deviceid', sign);
  return uri.toString();
}

/** JWT payload（解析失败回空对象，xunlei_protocol.dart:97-107）。 */
function jwt(token) {
  try {
    const part = String(token).split('.')[1];
    return JSON.parse(Buffer.from(part, 'base64').toString('utf8'));
  } catch {
    return {};
  }
}

/** 设备标识（XunleiDevices.get 的无状态形态）：凭据缺失时生成 32 位十六进制。 */
function ensureDevice(credential = {}) {
  const valid = (v) => /^[0-9a-fA-F]{32}$/.test(String(v ?? ''));
  const deviceId = valid(credential.deviceId) ? String(credential.deviceId) : newId().replaceAll('-', '');
  const peerId = valid(credential.peerId) ? String(credential.peerId) : newId().replaceAll('-', '');
  return { deviceId, peerId, deviceSign: deviceSign(deviceId) };
}

/** 登录服务暂不可用（xunlei_login.dart:86-98 的 HttpRequestFailure 等价物）。 */
class XunleiUnavailable extends AppError {
  constructor(status) {
    super('迅雷登录服务暂不可用，请稍后重试', { code: 'transient', retryable: true });
    this.status = status;
    this.name = 'XunleiUnavailable';
  }
}

/** 需要网页安全验证（reviewurl，xunlei_login.dart:13-24）。 */
class XunleiVerificationRequired extends AppError {
  constructor(url, creditKey, token, message, deviceId) {
    super(message, { code: 'verification_required' });
    this.url = url;
    this.creditKey = creditKey;
    this.token = token;
    this.deviceId = deviceId;
    this.name = 'XunleiVerificationRequired';
  }
}

const isMobile = (value) => /^\+?[0-9]{7,15}$/.test(String(value).trim());

class XunleiLoginService {
  /** @param {{now?: () => number}} [options] */
  constructor({ now } = {}) {
    this.now = now ?? Date.now;
  }

  /** @param {Record<string, any>} j @param {string} fallback */
  message(j, fallback) {
    return ifEmpty(ifEmpty(ifEmpty(jStr(j, 'errorDesc'), jStr(j, 'error_description')), jStr(j, 'message')), fallback);
  }

  /** 登录公共字段（xunlei_login.dart:44-67）。 */
  base(d, version, sdk, creditKey = '') {
    return {
      protocolVersion: '301',
      sequenceNo: `${10000000 + crypto.randomInt(0, 89999999)}`,
      platformVersion: '10',
      isCompressed: '0',
      appid: '40',
      clientVersion: version,
      peerID: d.peerId,
      appName: `ANDROID-${PACKAGE_NAME}`,
      sdkVersion: sdk,
      devicesign: d.deviceSign,
      netWorkType: 'WIFI',
      providerName: 'NONE',
      deviceModel: 'M2004J7AC',
      deviceName: 'Xiaomi_M2004j7ac',
      OSVersion: '12',
      creditkey: creditKey,
      hl: 'zh-CN',
    };
  }

  /** @param {string} path @param {Record<string, any>} body @param {string} agent */
  async post(path, body, agent) {
    const r = await http.postJson(`${AUTH_BASE}${path}`, body, {
      'User-Agent': agent,
      'Content-Type': 'application/json',
    });
    XunleiLoginService.checkAvailable(r);
    let j = {};
    try {
      j = r.json;
    } catch {
      /* 非 JSON 响应交给下面的成功判据报错 */
    }
    requireThat(
      r.successful || jStr(j, 'errorCode').length > 0 || jStr(j, 'error').length > 0,
      `迅雷登录请求失败（HTTP ${r.status}）`,
    );
    return j;
  }

  /** @param {import('../core/http').HttpResult} response */
  static checkAvailable(response) {
    if (response.status === 408 || response.status === 429 || response.status >= 500) {
      throw new XunleiUnavailable(response.status);
    }
  }

  /** 账号密码登录（rememberPassword 恒开：服务把密码放凭据字段供自动重登）。 */
  async password(username, password, device) {
    const account = String(username).trim();
    requireThat(account.length > 0 && String(password).length > 0, '请输入账号和密码');
    requireThat(account.length <= 254 && String(password).length <= 256, '账号或密码过长');
    const login = await this.post(
      '/xluser.core.login/v3/login',
      {
        ...this.base(device, '25.0.5.25', '513006'),
        userName: account,
        passWord: password,
        verifyKey: '',
        verifyCode: '',
        isMd5Pwd: '0',
      },
      'android-ok-http-client/xl-acc-sdk/version-5.1.3.513006',
    );
    return this.finish(login, device, account);
  }

  /** 发短信（xunlei_login.dart:133-157）。 @returns {Promise<{mobile, creditKey, token, deviceId}>} */
  async sendSms(mobile, device) {
    requireThat(isMobile(mobile), '请输入接收验证码的手机号');
    const j = await this.post(
      '/xluser.core.login/v3/sendsms',
      {
        ...this.base(device, VERSION, '231500'),
        mobile: String(mobile).trim(),
        register: '0',
      },
      'android-ok-http-client/xl-acc-sdk/version-5.0.12.512000',
    );
    requireThat(
      (!jStr(j, 'errorCode') || jStr(j, 'errorCode') === '0') &&
        (!jStr(j, 'error') || jStr(j, 'error') === 'success') &&
        jStr(j, 'creditkey'),
      this.message(j, '短信发送失败，可重试或使用网页验证'),
    );
    return { mobile: String(mobile).trim(), creditKey: jStr(j, 'creditkey'), token: jStr(j, 'token'), deviceId: device.deviceId };
  }

  /** 验证短信并完成登录（xunlei_login.dart:159-178）。 */
  async verifySms(challenge, code, device) {
    requireThat(/^[0-9]{4,8}$/.test(String(code).trim()), '请输入正确的短信验证码');
    requireThat(device.deviceId === challenge.deviceId && challenge.creditKey.length > 0, '验证已失效，请重新发送验证码');
    const j = await this.post(
      '/xluser.core.login/v3/smslogin',
      {
        ...this.base(device, VERSION, '231500', challenge.creditKey),
        mobile: challenge.mobile,
        smsCode: String(code).trim(),
        token: challenge.token,
        register: '0',
      },
      'android-ok-http-client/xl-acc-sdk/version-5.0.12.512000',
    );
    return this.finish(j, device, challenge.mobile);
  }

  /** 登录态客户端请求（xunlei_login.dart:180-198）。 */
  async appPost(path, body, device, captcha = '') {
    const response = await http.postJson(`${AUTH_BASE}${path}`, body, {
      'User-Agent': APP_UA,
      Accept: 'application/json;charset=UTF-8',
      'X-Client-Id': CLIENT_ID,
      'X-Device-Id': device.deviceId,
      'X-Client-Version': VERSION,
      ...(captcha ? { 'X-Captcha-Token': captcha } : {}),
    });
    XunleiLoginService.checkAvailable(response);
    return response;
  }

  /** sessionID 换访问令牌（xunlei_login.dart:200-286）。 */
  async finish(login, device, username) {
    const code = jStr(login, 'errorCode');
    const error = jStr(login, 'error');
    if (!(code === '0' || error === 'success') || !jStr(login, 'sessionID')) {
      if (error === 'review_panel' || code === '1007' || jStr(login, 'verifyType')) {
        const url = trustedPage(jStr(login, 'reviewurl')) ? jStr(login, 'reviewurl') : '';
        let creditKey = '';
        let token = '';
        try {
          const uri = new URL(url);
          creditKey = uri.searchParams.get('creditkey') ?? '';
          token = uri.searchParams.get('token') ?? '';
        } catch {
          /* url 为空串时参数同样为空 */
        }
        throw new XunleiVerificationRequired(url, creditKey, token, this.message(login, '请完成安全验证后继续登录'), device.deviceId);
      }
      throw new AppError(this.message(login, '登录失败，请检查账号密码或验证码'));
    }
    const timestamp = `${this.now()}`;
    const captchaResponse = await this.appPost(
      '/v1/shield/captcha/init',
      {
        action: 'POST:/auth/signin/token',
        captcha_token: '',
        client_id: CLIENT_ID,
        device_id: device.deviceId,
        meta: {
          username,
          client_version: VERSION,
          package_name: PACKAGE_NAME,
          timestamp,
          captcha_sign: captchaSign(device.deviceId, timestamp),
          user_id: jStr(login, 'userID'),
        },
        redirect_uri: 'xlaccsdk01://xunlei.com/callback?state=harbor',
      },
      device,
    );
    let captchaJson = {};
    try {
      captchaJson = captchaResponse.json;
    } catch {
      /* 走下方失败判据 */
    }
    const captcha = jStr(captchaJson, 'captcha_token');
    requireThat(captchaResponse.successful && captcha.length > 0, this.message(captchaJson, '安全验证初始化失败，请重试'));
    const response = await this.appPost(
      '/v1/auth/signin/token',
      {
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        provider: 'access_end_point_token',
        signin_token: jStr(login, 'sessionID'),
      },
      device,
      captcha,
    );
    let j = {};
    try {
      j = response.json;
    } catch {
      /* 走下方失败判据 */
    }
    const access = ifEmpty(jStr(j, 'access_token'), jStr(j, 'accessToken'));
    requireThat(response.successful && access.length > 0, this.message(j, '登录凭证获取失败，请重新登录'));
    const refresh = ifEmpty(jStr(j, 'refresh_token'), jStr(j, 'refreshToken'));
    const nickname = ifEmpty(jStr(login, 'nickName'), '迅雷用户');
    // finish 只返回协议字段；username/password/authType 由调用方按登录方式补充
    // （wenxi 在 password() 的 rememberPassword 分支里加，sms 不加）。
    return {
      primary: access,
      secondary: refresh,
      accessToken: access,
      refreshToken: refresh,
      captchaToken: captcha,
      deviceId: device.deviceId,
      peerId: device.peerId,
      deviceSign: device.deviceSign,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      clientVersion: VERSION,
      packageName: PACKAGE_NAME,
      userId: jStr(login, 'userID'),
      nickname,
    };
  }
}

module.exports = {
  AUTH_BASE,
  CLIENT_ID,
  CLIENT_SECRET,
  VERSION,
  PACKAGE_NAME,
  WEB_VERSION,
  WEB_PACKAGE_NAME,
  APP_UA,
  PAN_UA,
  DESKTOP_UA,
  WEB_CLIENT_ID,
  STORAGE_KEY,
  STORAGE_ORIGIN,
  ACCOUNT_ORIGIN,
  ACCOUNT_CLIENT_ID,
  LOGIN_URL,
  READ_SCRIPT,
  deviceSign,
  captchaSign,
  webCaptchaSign,
  trustedPage,
  trustedCallback,
  withDeviceSign,
  jwt,
  ensureDevice,
  isMobile,
  XunleiUnavailable,
  XunleiVerificationRequired,
  XunleiLoginService,
};
