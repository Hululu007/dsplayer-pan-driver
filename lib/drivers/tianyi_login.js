'use strict';
// 天翼云盘登录。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/domain/tianyi_web_login.dart       TianyiWebLogin（凭据编码/网页登录脚本）
//   lib/data/providers/tianyi_login.dart   TianyiLoginService / _TianyiLoginSession / _loginError
// 纯算法（RSA 加密、跳转链、Cookie 罐）在服务里完成；验证码图片/滑块见 tianyi_captcha.js。

const { AppError, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, asJson, ifEmpty, form, query } = require('../core/json');
const http = require('../core/http');
const { LoginCookieJar } = require('../core/cookie_jar');
const { parseRsaPublicKey, rsaEncryptTianyi } = require('../core/crypto');
const { cookiePairs, mergeCookies } = require('../core/credentials');

const WEB_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const ORIGIN = 'https://cloud.189.cn';

// ── TianyiWebLogin（tianyi_web_login.dart）──
const LOGIN_URL = 'https://cloud.189.cn/web/login.html';
const IDENTITY_URL = 'https://cloud.189.cn/api/open/user/getUserInfoForPortal.action';
// 只收能真正送达门户身份接口的域（tianyi_web_login.dart:11-17）
const COOKIE_URLS = [IDENTITY_URL, 'https://cloud.189.cn/api/', 'https://cloud.189.cn/'];
const ORIGINS = ['https://cloud.189.cn', 'https://m.cloud.189.cn', 'https://h5.cloud.189.cn'];
const MAX_COOKIE_CANDIDATES = 3;

const tryUrl = (value) => {
  try {
    return new URL(String(value ?? ''));
  } catch {
    return null;
  }
};

const trusted = (value) => {
  const uri = tryUrl(value);
  return uri != null && uri.protocol === 'https:' && uri.username === '' && (!uri.port || uri.port === '443') && ORIGINS.includes(uri.origin);
};

/** @param {unknown} value */
const decode = (value) => {
  if (value && typeof value === 'object' && !Array.isArray(value)) return asJson(value);
  if (typeof value !== 'string' || value.length > 131072 || !value.trimStart().startsWith('{')) return {};
  try {
    return asJson(JSON.parse(value));
  } catch {
    return {};
  }
};

/** 凭据原文里的 Cookie 部分（JSON 包装则取 cookie 字段）。 */
const cookieOf = (raw) => (String(raw ?? '').trimStart().startsWith('{') ? jStr(decode(raw), 'cookie') : String(raw ?? ''));

const browserIdOf = (value) => (typeof value === 'string' && /^[A-Za-z0-9_-]{8,256}$/.test(value) ? value : '');

/** 访问码候选（tianyi_web_login.dart:74-90）。 */
function cookieCandidates(raw) {
  const result = [];
  const values = decode(raw).cookieCandidates;
  if (!Array.isArray(values)) return result;
  for (const value of values.slice(0, MAX_COOKIE_CANDIDATES)) {
    if (
      typeof value !== 'string' ||
      value.length > 16384 ||
      // eslint-disable-next-line no-control-regex
      /[\x00-\x1f\x7f-\x9f]/.test(value) ||
      !/(?:^|;)\s*(?:COOKIE_LOGIN_USER|LOGIN_USER)=[^;\s]+/.test(value)
    ) {
      continue;
    }
    result.push(value.trim());
  }
  return result;
}

/** 归一凭据：Cookie + browserId + 多候选打包（tianyi_web_login.dart:92-106）。 */
function encode(cookie, browser, { candidates = [] } = {}) {
  const id = browserIdOf(browser);
  const headers = cookieCandidates({ cookieCandidates: candidates });
  return id === '' && headers.length < 2
    ? cookie
    : JSON.stringify({
        cookie,
        ...(id ? { browserId: id } : {}),
        ...(headers.length > 1 ? { cookieCandidates: headers } : {}),
      });
}

/** 凭据字段（tianyi_web_login.dart:108-116）。 */
function fields(raw) {
  const out = { primary: cookieOf(raw) };
  const id = browserIdOf(decode(raw).browserId);
  if (id) out.browserId = id;
  const candidates = cookieCandidates(raw);
  if (candidates.length > 1) out.cookieCandidates = JSON.stringify({ cookieCandidates: candidates });
  return out;
}

/**
 * 浏览器采集的 Cookie 候选（auth.dart:249-272）：同名 Cookie 不同路径/域时保留观察到的备选。
 * @param {string[]} values
 */
function browserCookieCandidates(values) {
  const pairs = cookiePairs(mergeCookies(values));
  const header = (entries) => Object.entries(entries).map(([k, v]) => `${k}=${v}`).join('; ');
  const candidates = new Set([header(pairs)]);
  for (const name of ['COOKIE_LOGIN_USER', 'LOGIN_USER']) {
    for (const raw of values) {
      for (const part of String(raw).split(';')) {
        const value = cookiePairs(part)[name];
        if (value == null || value === pairs[name]) continue;
        candidates.add(header({ ...pairs, [name]: value }));
        if (candidates.size >= MAX_COOKIE_CANDIDATES) return [...candidates];
      }
    }
  }
  return [...candidates];
}

// ── 登录错误映射（tianyi_login.dart:141-174）──
function loginError(code) {
  switch (code) {
    case -2:
    case -1101:
      return '天翼安全验证未通过，请重新登录';
    case -135:
    case -136:
    case -20099:
      return '天翼登录验证已过期，请重新登录';
    case -134:
      return '天翼要求进一步验证账号身份，请切换网页登录完成验证';
    case 68:
    case -3:
    case -70:
      return '天翼暂时限制了当前网络的登录，请稍后重试';
    case -66:
    case 51323:
      return '天翼登录错误次数已达上限，请稍后重试或在官方客户端找回密码';
    case 51014:
    case -30199:
    case -51317:
    case -4:
    case 51317:
      return '天翼要求先更新账号密码，请在官方客户端修改后重试';
    case 51179:
    case 51325:
    case -151:
      return '天翼账号已被冻结或限制，请在官方客户端检查账号状态';
    case 51175:
    case 51176:
      return '短信验证码已失效，请重新获取';
    case 51177:
      return '短信验证码错误，请重新输入';
    case -51009:
    case -1000:
    case -5:
    case 500:
    case 51003:
    case 51004:
    case 51009:
    case -64:
      return '天翼登录服务暂时不可用，请稍后重试';
    case 51002:
    case -51002:
    case -16:
    case -150:
    case -149:
    case -17:
    case -15:
    case -10:
    case -9:
    case -1:
    case 51001:
    case 51005:
    case 51101:
    case -69:
      return '天翼账号或密码错误，请检查后重试';
    default:
      return `天翼登录未完成，请稍后重试（${code}）`;
  }
}

/**
 * 官方账号 API 登录会话（_TianyiLoginSession）：loginUrl.action 取 lt/reqId →
 * encryptConf 取 RSA 公钥 → loginSubmit → 跟随 toUrl 落 Cookie。
 */
class TianyiLoginSession {
  /** @param {{now?: () => number, cloudUa?: import('../core/ua_pool').CloudBrowserUa}} [options] */
  constructor({ now, cloudUa } = {}) {
    this.now = now ?? Date.now;
    this.cloudUa = cloudUa ?? null;
    this.cookies = new LoginCookieJar(['cloud.189.cn', 'open.e.189.cn', 'e.189.cn', '189.cn'], () => this.now());
    this.page = null;
    this.config = {};
    this.rsa = null;
    this.prefix = '';
    this.headers = {};
  }

  /** @param {URL|string|null} uri */
  static trusted(uri) {
    const u = tryUrl(uri);
    return u != null && u.protocol === 'https:' && u.username === '' && (!u.port || u.port === '443') && ['cloud.189.cn', 'open.e.189.cn'].includes(u.hostname);
  }

  /** @param {string} method @param {URL|string} uri @param {{body?: string}} [options] */
  async request(method, uri, { body } = {}) {
    const target = uri instanceof URL ? uri : new URL(String(uri));
    requireThat(TianyiLoginSession.trusted(target), '天翼返回了无效的登录地址，请稍后重试');
    const cookie = this.cookies.header(target);
    const headers = {
      'User-Agent': WEB_UA,
      Accept: 'application/json, text/plain, */*',
      ...(target.hostname === 'open.e.189.cn' ? { Origin: 'https://open.e.189.cn', ...this.headers } : {}),
      ...(cookie ? { Cookie: cookie } : {}),
    };
    const response = await this.send(method, target, body, headers);
    this.cookies.absorb(target, response);
    return response;
  }

  /** 经 UA 池发请求（wenxi 登录 http 为 browser() 包装）。 */
  async send(method, target, body, headers) {
    if (!this.cloudUa) {
      return http.request(method, target.toString(), {
        body,
        headers,
        contentType: body == null ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
        followRedirects: false,
      });
    }
    const { response } = await this.cloudUa.send(
      'tianyi',
      method,
      target.toString(),
      headers,
      (address, sent) =>
        http.request(method, address, {
          body,
          headers: sent,
          contentType: body == null ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
          followRedirects: false,
        }),
      { read: method === 'GET' },
    );
    return response;
  }

  /** 跟随登录跳转链，≤8 跳（tianyi_login.dart:321-337）。 */
  async follow(first) {
    let uri = first instanceof URL ? first : new URL(String(first));
    const visited = new Set();
    for (let redirects = 0; redirects < 8; redirects++) {
      requireThat(TianyiLoginSession.trusted(uri) && !visited.has(uri.toString()), '天翼登录跳转无效，请重试');
      visited.add(uri.toString());
      const response = await this.request('GET', uri);
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.header('location');
        requireThat(location.length > 0, '天翼登录跳转信息不完整，请重试');
        uri = new URL(location, uri);
      } else {
        requireThat(response.successful, '天翼登录服务连接失败，请稍后重试');
        return uri;
      }
    }
    throw new AppError('天翼登录跳转次数过多，请重试');
  }

  /** @param {string} path @param {Record<string, any>} fieldsData */
  post(path, fieldsData) {
    return this.request('POST', new URL(`https://open.e.189.cn/api/logbox/${path}`), { body: form(fieldsData) });
  }

  /** @param {import('../core/http').HttpResult} response */
  json(response) {
    requireThat(response.successful && Buffer.byteLength(response.body) <= 65536, '天翼登录服务响应异常，请稍后重试');
    return response.json;
  }

  /** 登录入口页与加密参数（tianyi_login.dart:354-406）。 */
  async prepare() {
    this.page = await this.follow(
      query(`${ORIGIN}/api/portal/loginUrl.action`, {
        redirectURL: `${ORIGIN}/web/redirect.html`,
        defaultSaveName: '3',
        defaultSaveNameCheck: 'uncheck',
      }),
    );
    const parameters = this.page.searchParams;
    requireThat(this.page.hostname === 'open.e.189.cn' && parameters.get('appId') === 'cloud', '天翼登录入口响应异常，请重试');
    for (const name of ['lt', 'reqId']) {
      const value = parameters.get(name) ?? '';
      requireThat(
        // eslint-disable-next-line no-control-regex
        value.length > 0 && value.length <= 4096 && !/[\x00-\x20\x7f]/.test(value),
        '天翼登录参数不完整，请重试',
      );
    }
    this.headers = { lt: parameters.get('lt'), reqId: parameters.get('reqId'), Referer: this.page.toString() };
    const app = this.json(await this.post('oauth2/appConf.do', { version: '2.0', appKey: 'cloud' }));
    requireThat(jStr(app, 'result') === '0', '天翼登录配置已失效，请重试');
    this.config = jObj(app, 'data');
    requireThat(
      jStr(this.config, 'appKey') === 'cloud' &&
        jStr(this.config, 'accountType').length > 0 &&
        jStr(this.config, 'paramId').length > 0 &&
        TianyiLoginSession.trusted(jStr(this.config, 'returnUrl')) &&
        tryUrl(jStr(this.config, 'returnUrl'))?.hostname === 'cloud.189.cn',
      '天翼登录配置不完整，请重试',
    );
    const encryption = this.json(await this.post('config/encryptConf.do', { appId: 'cloud' }));
    requireThat(jStr(encryption, 'result') === '0', '天翼登录加密参数获取失败，请重试');
    this.prefix = jStr(jObj(encryption, 'data'), 'pre');
    requireThat(/^\{[A-Za-z0-9_-]{1,16}\}$/.test(this.prefix), '天翼登录加密格式已变化，请稍后重试');
    this.rsa = parseRsaPublicKey(jStr(jObj(encryption, 'data'), 'pubKey'));
  }

  /** {pre} + RSAES-PKCS1-v1_5（CESU-8、小写 hex 剥前导 00）（tianyi_login.dart:408）。 */
  encrypt(value) {
    return `${this.prefix}${rsaEncryptTianyi(this.rsa, value)}`;
  }

  get loginFields() {
    return {
      appKey: jStr(this.config, 'appKey'),
      pageKey: jStr(this.config, 'pageKey'),
      accountType: jStr(this.config, 'accountType'),
      mailSuffix: jStr(this.config, 'mailSuffix'),
      clientType: this.config.clientType,
      isOauth2: this.config.isOauth2,
      returnUrl: encodeURIComponent(jStr(this.config, 'returnUrl')),
      cb_SaveName: '0',
      state: jStr(this.config, 'state'),
      paramId: jStr(this.config, 'paramId'),
    };
  }
}

module.exports = {
  WEB_UA,
  ORIGIN,
  LOGIN_URL,
  IDENTITY_URL,
  COOKIE_URLS,
  ORIGINS,
  MAX_COOKIE_CANDIDATES,
  tryUrl,
  trusted,
  decode,
  cookieOf,
  browserIdOf,
  cookieCandidates,
  encode,
  fields,
  browserCookieCandidates,
  loginError,
  TianyiLoginSession,
  ifEmpty,
  jInt,
  jStr,
};
