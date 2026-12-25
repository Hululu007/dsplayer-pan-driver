'use strict';
// 腾讯微云驱动（仅个人盘）。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/weiyun.dart       WeiyunConnector（DiskUserInfoGet / DiskDirList /
//                                        DiskFileBatchDownload + Cookie 吸收 + 微信 token 续期）
//   lib/domain/weiyun_web_login.dart     WeiyunWebLogin（tokenInfo / requestHeader / csrf / encode）
//   lib/domain/auth.dart                 WebLoginTarget.targets[weiyun]、LoginCredentials 的
//                                        plausible / normalize / candidate 与 _weiyunRequestReady
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore / owner 版本比对替换为「壳带 auth、
// 响应回 authPatch」；请求地址、信封结构、判据、Cookie 刷新节奏、错误文案原样保留。
// 未移植：上传（weiyun_upload.dart / weiyun_hash.dart，含非标准 SHA-1）、建目录 / 重命名 /
// 移动 / 删除（LibDirPathGet / DiskDirCreate / DiskDirAttrModify / DiskFileRename /
// DiskDirFileBatchMove / DiskDirFileBatchDeleteEx）。微云本身不支持分享解析。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jBool, jObj, jList, objects, ifEmpty, query, tryInt } = require('../core/json');
const http = require('../core/http');
const { cookiePairs, mergeCookies } = require('../core/credentials');
const { parseSetCookie } = require('../core/cookie_jar');
const { checkedCloudUrl, cloudChecksum } = require('../core/token_session');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded } = require('../core/retry');
const { TokenSessions } = require('../core/token_session');
const links = require('../core/links');

const WEB = 'https://www.weiyun.com';
// WebLoginTarget.desktopUserAgent（auth.dart:820）
const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// ───────── WeiyunWebLogin（weiyun_web_login.dart:21-109） ─────────

const TOKEN_INFO_NUMBERS = ['token_type', 'login_key_type', 'env_id'];
const TOKEN_INFO_STRINGS = ['openid', 'qq_openid', 'open_appid', 'access_token', 'login_key_value'];
const REQUEST_HEADER_NUMBERS = ['user_flag', 'env_id', 'appid', 'type', 'version', 'major_version', 'minor_version', 'fix_version'];
const REQUEST_HEADER_STRINGS = ['uin', 'qq_openid', 'wx_openid'];

/** 解析（可能是 JSON 字符串包裹的）捕获对象。 @param {any} value @returns {Record<string, any>} */
function decode(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  const raw = String(value ?? '');
  if (raw.length > 131072 || !raw.trimStart().startsWith('{')) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** @param {string} raw 捕获 JSON 里存的 Cookie 或裸 Cookie 串 */
function cookieOf(raw) {
  return String(raw ?? '').trimLeft().startsWith('{') ? jStr(decode(raw), 'cookie') : String(raw ?? '');
}

/** 白名单字段抽取（weiyun_web_login.dart:59 _fields）。 */
function capturedFields(raw, numbers, strings) {
  const source = decode(raw);
  const result = {};
  for (const name of numbers) {
    const number = tryInt(jStr(source, name));
    if (number !== null && number >= 0 && number <= 0x7fffffff) result[name] = number;
  }
  for (const name of strings) {
    const value = jStr(source, name);
    if (value && value.length <= 8192 && !/[\x00-\x1f\x7f-\x9f]/.test(value)) result[name] = value;
  }
  return result;
}

/** @param {any} raw 捕获的 tokenInfo（对象或 JSON 串） */
function capturedTokenInfo(raw) {
  return capturedFields(raw, TOKEN_INFO_NUMBERS, TOKEN_INFO_STRINGS);
}

/** @param {any} raw 捕获的 requestHeader（对象或 JSON 串） */
function capturedRequestHeader(raw) {
  return capturedFields(raw, REQUEST_HEADER_NUMBERS, REQUEST_HEADER_STRINGS);
}

/** @param {any} value */
function csrfOf(value) {
  const raw = typeof value === 'string' ? value : '';
  return raw.length <= 512 && /^[A-Za-z0-9_-]+$/.test(raw) ? raw : '';
}

/** 捕获内容编码成凭据原文（weiyun_web_login.dart:85 encode）。 @param {string} cookie @param {any} captured */
function encodeCaptured(cookie, captured) {
  const source = captured ?? {};
  const info = capturedTokenInfo(source.tokenInfo);
  const header = capturedRequestHeader(source.requestHeader);
  const token = csrfOf(source.csrf);
  if (!Object.keys(info).length && !Object.keys(header).length && !token) return cookie;
  return JSON.stringify({
    cookie,
    ...(Object.keys(info).length ? { tokenInfo: info } : {}),
    ...(Object.keys(header).length ? { requestHeader: header } : {}),
    ...(token ? { csrf: token } : {}),
  });
}

/** 凭据原文 → 凭据字段（weiyun_web_login.dart:98 fields / auth.dart:468 candidate[weiyun]）。 @param {string} raw */
function weiyunFields(raw) {
  const captured = decode(raw);
  const info = capturedTokenInfo(captured.tokenInfo);
  const header = capturedRequestHeader(captured.requestHeader);
  const token = csrfOf(captured.csrf);
  return {
    primary: cookieOf(raw),
    ...(Object.keys(info).length ? { weiyunTokenInfo: JSON.stringify(info) } : {}),
    ...(Object.keys(header).length ? { weiyunRequestHeader: JSON.stringify(header) } : {}),
    ...(token ? { weiyunCsrf: token } : {}),
  };
}

/** auth.dart:393 _weiyunRequestReady：捕获里有可用 tokenInfo 且拿到 csrf 或 wyctoken。 @param {string} raw */
function requestReady(raw) {
  const captured = decode(raw);
  const info = capturedTokenInfo(captured.tokenInfo);
  return (
    'token_type' in info &&
    'login_key_type' in info &&
    (csrfOf(captured.csrf).length > 0 || Boolean(cookiePairs(jStr(captured, 'cookie')).wyctoken))
  );
}

/** LoginCredentials.plausible(weiyun)（auth.dart:380-388）。 @param {string} raw */
function plausibleWeiyun(raw) {
  if (!raw.trim() || /[\x00-\x1f\x7f-\x9f]/.test(raw)) return false;
  const cookie = cookieOf(raw);
  if (/[\x00-\x1f\x7f-\x9f]/.test(cookie)) return false;
  const p = cookiePairs(cookie);
  return (
    (Boolean(p.openid) && Boolean(p.access_token) && Boolean(p.wy_appid)) ||
    Boolean(p.weiyun_qq_openid) ||
    Boolean(p.weiyun_wx_openid) ||
    (Boolean(p.p_skey) && (Boolean(p.uin) || Boolean(p.p_uin))) ||
    (Object.keys(p).length > 0 && requestReady(raw))
  );
}

/**
 * 从 Cookie 推断 tokenInfo（weiyun.dart:36 tokenInfo 静态分支）。
 * @param {Record<string, string>} cookies
 */
function cookieTokenInfo(cookies) {
  const branch =
    'weiyun_qq_openid' in cookies || 'weiyun_wx_openid' in cookies
      ? '2'
      : 'openid' in cookies && 'access_token' in cookies
        ? '1'
        : cookies.wy_uf;
  if (branch === '1') {
    return {
      token_type: 1,
      openid: cookies.openid ?? '',
      open_appid: cookies.wy_appid ?? '',
      access_token: cookies.access_token ?? '',
      login_key_type: 192,
      login_key_value: cookies.access_token ?? '',
    };
  }
  if (branch === '2') {
    return {
      token_type: 3,
      login_key_type: 1540,
      ...(cookies.weiyun_qq_openid ? { qq_openid: cookies.weiyun_qq_openid } : {}),
      ...(cookies.weiyun_wx_openid ? { openid: cookies.weiyun_wx_openid } : {}),
    };
  }
  return { token_type: 0, login_key_type: 27, login_key_value: cookies.p_skey ?? '', openid: '' };
}

// ───────── 网页登录采集脚本（weiyun_web_login.dart:113-167 bootstrapScript 改写为可轮询形态） ─────────

const CAPTURE_SCRIPT = `(() => {
  if (window.top !== window || !['https://www.weiyun.com', 'https://weiyun.com', 'https://user.weiyun.com'].includes(location.origin)) return '';
  if (!window.__dsPanWeiyunLogin) {
    const state = { latest: null };
    const parse = (value) => {
      if (value && typeof value === 'object') return value;
      if (typeof value !== 'string' || value.length > 131072) return {};
      try { return JSON.parse(value); } catch (_) { return {}; }
    };
    const capture = (address, body) => {
      try {
        const url = new URL(address, location.href);
        if (url.origin !== 'https://www.weiyun.com' || !url.pathname.startsWith('/webapp/json/')) return;
        if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) body = body.toString();
        let data = parse(body);
        if (typeof FormData !== 'undefined' && body instanceof FormData) {
          data = { req_body: body.get('req_body'), req_header: body.get('req_header') };
        }
        if (!data.req_body && typeof body === 'string') {
          const form = new URLSearchParams(body);
          data = { req_body: form.get('req_body'), req_header: form.get('req_header') };
        }
        const request = parse(data.req_body);
        const header = parse(data.req_header);
        const info = request.ReqMsg_body && request.ReqMsg_body.ext_req_head ? request.ReqMsg_body.ext_req_head.token_info : null;
        if (!info || typeof info !== 'object' || info.token_type == null || info.login_key_type == null) return;
        state.latest = { tokenInfo: info, requestHeader: header, csrf: url.searchParams.get('g_tk') || '' };
      } catch (_) {}
    };
    if (typeof XMLHttpRequest !== 'undefined') {
      const urls = new WeakMap();
      const open = XMLHttpRequest.prototype.open;
      const send = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function(method, url) { urls.set(this, String(url)); return open.apply(this, arguments); };
      XMLHttpRequest.prototype.send = function(body) { capture(urls.get(this), body); return send.apply(this, arguments); };
    }
    if (typeof window.fetch === 'function') {
      const fetch = window.fetch;
      window.fetch = function(input, init) {
        const address = typeof input === 'string' || input instanceof URL ? String(input) : (input && input.url);
        if (init && init.body != null) capture(address, init.body instanceof URLSearchParams ? init.body.toString() : init.body);
        else if (typeof Request !== 'undefined' && input instanceof Request) {
          try { input.clone().text().then(function(body) { capture(address, body); }).catch(function() {}); } catch (_) {}
        }
        return fetch.apply(this, arguments);
      };
    }
    window.__dsPanWeiyunLogin = state;
  }
  const latest = window.__dsPanWeiyunLogin.latest;
  if (!latest) return '';
  return JSON.stringify(Object.assign({}, latest, { cookie: document.cookie || '' }));
})()`;

// ───────── 时间格式（personal_cloud.dart:5 personalCloudDate + cloud_file_time.dart 数值/紧凑分支） ─────────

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

/** @param {string} value */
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

/** 新旧凭据的差异（只回变化的键）。 @param {Record<string, any>|null} before @param {Record<string, any>} after */
function changedKeys(before, after) {
  const patch = {};
  for (const [key, value] of Object.entries(after ?? {})) {
    if (before?.[key] !== value) patch[key] = value;
  }
  return patch;
}

class WeiyunDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.sessions = new TokenSessions({ key: 'weiyun', shortName: '微云' }, { now: this.now });
    this.browserUa = new CloudBrowserUa();
    this.gateTail = Promise.resolve();
  }

  meta() {
    return {
      id: 'weiyun',
      label: '腾讯微云',
      version: '0.1.0',
      loginModes: ['web', 'cookie'],
      supportsShare: false,
      shareRequiresAccount: true,
      downloadRequiresAccount: true,
      probeable: false,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/weiyun.dart',
          'lib/domain/weiyun_web_login.dart',
          'lib/domain/auth.dart',
          'lib/data/providers/personal_cloud.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[weiyun]），壳据此开登录 WebView。 */
  webLogin() {
    return {
      url: `${WEB}/disk`,
      allowedHosts: [
        `${WEB}/disk`,
        `${WEB}/webapp/`,
        `${WEB}/qq_connect`,
        `${WEB}/web/callback/common_qq_login_ok.html`,
        `${WEB}/`,
        'https://user.weiyun.com/login/verify_code',
        'https://user.weiyun.com/newcgi/',
        'https://user.weiyun.com/',
      ],
      // wenxi cookieUrls（auth.dart:1121-1124）优先读账号 API 收到的 cookie——
      // 含 /webapp/json/ path 限定下的 HttpOnly 授权 cookie，磁盘页同名 cookie
      // 不作数；根域兜底其余 cookie
      cookieDomains: ['https://www.weiyun.com/webapp/json/weiyunQdiskClient/DiskUserInfoGet', `${WEB}/`],
      capture: 'script',
      // 壳周期性执行：拦截 /webapp/json/ 请求体拿 tokenInfo / requestHeader / csrf，
      // 返回 JSON 串（含页面 Cookie），空串表示尚未采集到
      script: CAPTURE_SCRIPT,
      scriptIntervalMs: 500,
      userAgent: DESKTOP_UA,
      desktopMode: true,
      clearCookieDomains: ['https://ssl.ptlogin2.weiyun.com', 'https://open.weixin.qq.com'],
    };
  }

  // ───────── 凭据 ─────────

  /** @param {string} raw */
  plausible(raw) {
    return plausibleWeiyun(String(raw ?? ''));
  }

  normalize(raw) {
    const value = String(raw ?? '').trim();
    const encoded = encodeCaptured(mergeCookies([cookieOf(value)]), decode(value));
    requireThat(plausibleWeiyun(encoded), '请粘贴微云登录后的完整 Cookie，支持 QQ 或微信登录');
    return encoded;
  }

  /** @param {string} url */
  shareId(url) {
    if (!hostIsWeiyun(url)) return null;
    let uri;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    return uri.hostname.toLowerCase() === 'share.weiyun.com' ? links.pathId(url, '/(?:s/)?([A-Za-z0-9_-]+)') : null;
  }

  // ───────── 请求（weiyun.dart:27 _cookies / 29 _headers / 67 _absorb / 194 _call / 277 _response） ─────────

  /** @param {import('../core/token_session').TokenSession} session */
  headers(session) {
    return {
      'User-Agent': DESKTOP_UA,
      Referer: `${WEB}/disk`,
      Origin: WEB,
      Cookie: session.credential.primary,
    };
  }

  /**
   * 所有 HTTP 都经 CloudBrowserUa（wenxi 里 WeiyunConnector 挂 browser(weiyun) JsonHttp）。
   * @param {import('../core/token_session').TokenSession} session
   * @param {string} method @param {string} url @param {Record<string, string>} headers
   * @param {{body?: string, contentType?: string, followRedirects?: boolean, read?: boolean}} [options]
   */
  browserSend(session, method, url, headers, { body, contentType, followRedirects = true, read = false } = {}) {
    const request = (address, sent) => http.request(method, address, { body, headers: sent, contentType, followRedirects });
    const isRead = ['GET', 'HEAD'].includes(method.toUpperCase()) || read === true;
    const send = async () =>
      // CloudBrowserUa.send 返回 {response, userAgent}
      (await this.browserUa.send('weiyun', method, url, headers, request, { credential: session.credential, read: isRead })).response;
    return isRead ? guarded(send) : send();
  }

  /** 吸收 Set-Cookie（weiyun.dart:67 _absorb，只认 weiyun.com 域）。 @param {import('../core/token_session').TokenSession} session @param {import('../core/http').HttpResult} response */
  async absorb(session, response) {
    const values = cookiePairs(session.credential.primary);
    const before = session.credential.primary;
    for (const raw of response.setCookies()) {
      if (/[\r\n\x00]/.test(raw)) continue;
      let cookie;
      try {
        cookie = parseSetCookie(raw);
      } catch {
        continue;
      }
      const domain = String(cookie.domain || 'www.weiyun.com').replace(/^\./, '').toLowerCase();
      if (!['weiyun.com', 'www.weiyun.com'].includes(domain)) continue;
      if (
        !cookie.value ||
        (cookie.maxAge !== null && cookie.maxAge <= 0) ||
        (cookie.expires !== null && cookie.expires <= this.now())
      ) {
        delete values[cookie.name];
      } else {
        values[cookie.name] = cookie.value;
      }
    }
    const current = Object.entries(values)
      .map(([key, value]) => `${key}=${value}`)
      .join('; ');
    if (current !== before) await this.sessions.update(session, { primary: current });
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

  /** 探活：访问网盘页看 wyctoken（weiyun.dart:97 _touch）。 @param {import('../core/token_session').TokenSession} session */
  async touch(session) {
    const response = await this.browserSend(session, 'GET', `${WEB}/disk`, this.headers(session), { followRedirects: false });
    await this.absorb(session, response);
    return response.successful && Boolean(cookiePairs(session.credential.primary).wyctoken);
  }

  /** Cookie 续期（weiyun.dart:110 _refresh）：先探活，失败走微信 refresh_token。 @param {import('../core/token_session').TokenSession} session @param {{rejected?: string|null}} [options] */
  async refresh(session, { rejected = null } = {}) {
    await this.gate(async () => {
      if (rejected != null && session.credential.primary !== rejected) return;
      if (!(await this.touch(session))) {
        const cookies = cookiePairs(session.credential.primary);
        if (cookieTokenInfo(cookies).token_type !== 1 || !cookies.refresh_token || !cookies.wy_appid) {
          throw new LoginRequired('微云登录已失效，请重新网页登录');
        }
        const response = await this.browserSend(
          session,
          'GET',
          query('https://api.weixin.qq.com/sns/oauth2/refresh_token', {
            grant_type: 'refresh_token',
            appid: cookies.wy_appid,
            refresh_token: cookies.refresh_token,
          }),
          { 'User-Agent': DESKTOP_UA },
          { followRedirects: false },
        );
        const data = response.json;
        if (
          !response.successful ||
          jInt(data, 'errcode') !== 0 ||
          !jStr(data, 'access_token') ||
          !jStr(data, 'refresh_token') ||
          jStr(data, 'openid') !== cookies.openid
        ) {
          throw new LoginRequired('微云微信登录已失效，请重新网页登录');
        }
        const merged = { ...cookies };
        for (const key of ['access_token', 'refresh_token', 'openid']) {
          requireThat(!/[;\s\x00-\x1f]/.test(jStr(data, key)), '微云返回的登录凭据无效');
          merged[key] = jStr(data, key);
        }
        await this.sessions.update(session, {
          primary: Object.entries(merged)
            .map(([key, value]) => `${key}=${value}`)
            .join('; '),
          weiyunTokenInfo: '',
          weiyunCsrf: '',
        });
        if (!(await this.touch(session))) {
          throw new LoginRequired('微云登录已失效，请重新网页登录');
        }
      }
      await this.sessions.update(session, { csrfCheckedAt: String(this.now()) });
    });
  }

  /** 打开会话并校验捕获信息（weiyun.dart:165 _session）。 @param {Record<string, any>|null} credential @param {{candidate?: boolean}} [options] */
  async session(credential, { candidate = false } = {}) {
    const session = this.sessions.open(credential ?? {}, { candidate });
    const captured = {
      tokenInfo: capturedTokenInfo(session.field('weiyunTokenInfo')),
      requestHeader: capturedRequestHeader(session.field('weiyunRequestHeader')),
      csrf: session.field('weiyunCsrf'),
    };
    if (!plausibleWeiyun(encodeCaptured(session.credential.primary, captured))) {
      throw new LoginRequired('微云登录信息不完整，请重新网页登录');
    }
    const last = tryInt(session.field('csrfCheckedAt')) ?? 0;
    const cookies = cookiePairs(session.credential.primary);
    const observed =
      'token_type' in captured.tokenInfo &&
      'login_key_type' in captured.tokenInfo &&
      (csrfOf(captured.csrf).length > 0 || Boolean(cookies.wyctoken));
    if (!observed && (!cookies.wyctoken || this.now() - last >= 300000)) {
      await this.refresh(session);
    }
    return session;
  }

  /**
   * 微云文件 API 调用（weiyun.dart:194 _call）。
   * @param {import('../core/token_session').TokenSession} session
   * @param {string} name @param {number} cmd @param {Record<string, any>} body
   * @param {{protocol?: string, read?: boolean}} [options]
   */
  async call(session, name, cmd, body, { protocol = 'weiyunQdiskClient', read = false } = {}) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const cookies = cookiePairs(session.credential.primary);
      const observed = capturedTokenInfo(session.field('weiyunTokenInfo'));
      const info = 'token_type' in observed && 'login_key_type' in observed ? observed : cookieTokenInfo(cookies);
      // 网页采集后可刷新的 Cookie 值要回填
      if (jInt(info, 'token_type', -1) === 0 && 'p_skey' in cookies) {
        info.login_key_value = cookies.p_skey;
      } else if (jInt(info, 'token_type', -1) === 1 && 'access_token' in cookies) {
        info.access_token = cookies.access_token;
        info.login_key_value = cookies.access_token;
      }
      const rejected = session.credential.primary;
      const url = query(`${WEB}/webapp/json/${protocol}/${name}`, {
        g_tk: ifEmpty(cookies.wyctoken ?? '', session.field('weiyunCsrf')),
        cmd,
      });
      const payload = JSON.stringify({
        req_header: JSON.stringify({
          seq: Math.trunc(this.now() / 1000),
          cmd,
          wx_openid: info.openid ?? '',
          qq_openid: info.qq_openid ?? null,
          user_flag: info.token_type ?? null,
          env_id: info.env_id ?? null,
          type: 1,
          appid: 30013,
          version: 3,
          major_version: 3,
          minor_version: 3,
          fix_version: 3,
          ...capturedRequestHeader(session.field('weiyunRequestHeader')),
        }),
        req_body: JSON.stringify({
          ReqMsg_body: {
            ext_req_head: {
              token_info: info,
              language_info: { language_type: 2052 },
            },
            [`.weiyun.${name}MsgReq_body`]: body,
          },
        }),
      });
      const response = await this.browserSend(session, 'POST', url, this.headers(session), {
        body: payload,
        contentType: 'application/json; charset=utf-8',
        followRedirects: false,
        read,
      });
      if ([401, 403].includes(response.status)) {
        if (attempt === 0) {
          await this.refresh(session, { rejected });
          continue;
        }
        throw new LoginRequired('微云登录已失效，请重新网页登录');
      }
      await this.absorb(session, response);
      return this.response(response, name);
    }
    throw new LoginRequired('微云登录已失效，请重新网页登录');
  }

  /** 响应信封解析（weiyun.dart:277 _response）。 @param {import('../core/http').HttpResult} response @param {string} name */
  response(response, name) {
    const object = (value) => {
      if (typeof value === 'string') {
        try {
          value = JSON.parse(value);
        } catch {
          return null;
        }
      }
      return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
    };
    const status = (value, key) => (value && key in value ? (tryInt(jStr(value, key)) ?? -1) : 0);
    const data = response.json;
    const envelope = object(data.data) ?? object(data.result);
    const header = object(envelope?.rsp_header);
    const body = object(envelope?.rsp_body);
    const result = object(body?.RspMsg_body);
    // 成功响应允许省略值为 0 的状态字段；显式非 0 状态一律失败
    const outerCode = status(data, 'ret');
    const innerCode = header === null ? null : status(header, 'retcode');
    if (!response.successful || outerCode !== 0 || header === null || innerCode !== 0 || result === null) {
      if (!response.successful || outerCode !== 0 || (innerCode !== null && innerCode !== 0)) {
        const code = outerCode !== 0 ? outerCode : (innerCode ?? response.status);
        throw new AppError(`微云请求失败（${code}），请稍后重试或重新登录`);
      }
      throw new AppError('微云响应缺少有效数据，请刷新重试');
    }
    return object(result[`.weiyun.${name}MsgRsp_body`]) ?? object(result[`weiyun.${name}MsgRsp_body`]) ?? result;
  }

  // ───────── 账号（weiyun.dart:332 _account） ─────────

  /** @param {import('../core/token_session').TokenSession} session */
  async account(session) {
    const data = await this.call(session, 'DiskUserInfoGet', 2201, {
      is_get_upload_flow_flag: false,
      is_get_high_speed_flow_info: false,
      is_get_weiyun_flag: false,
      is_get_space_clean_info: false,
      is_get_user_reward_info: false,
    }, { read: true });
    requireThat(jInt(data, 'uin') > 0 && jStr(data, 'main_dir_key'), '微云未返回有效账号和根目录');
    await this.sessions.update(session, { userId: jStr(data, 'uin'), rootId: jStr(data, 'main_dir_key') });
    return {
      name: ifEmpty(jStr(data, 'nick_name'), '微云用户'),
      used: jInt(data, 'used_space'),
      total: jInt(data, 'total_space'),
    };
  }

  /** 登录确认（weiyun.dart:355 authenticate）。 @param {Record<string, any>|null} credential */
  async authenticate(credential) {
    const session = await this.session(credential, { candidate: true });
    const account = await this.account(session);
    return { credentials: session.credential, account };
  }

  // ───────── 列目录（weiyun.dart:384 list） ─────────

  /** @param {import('../core/token_session').TokenSession} session @param {string} parentId */
  async list(session, parentId) {
    const result = [];
    const ids = new Set();
    for (let page = 0; page < 1000; page++) {
      const data = await this.call(session, 'DiskDirList', 2208, {
        dir_key: parentId,
        start: result.length,
        count: 500,
        sort_field: 1,
        reverse_order: false,
        get_type: 0,
        get_abstract_url: false,
        get_dir_detail_info: false,
      }, { protocol: 'weiyunQdisk', read: true });
      requireThat(
        Array.isArray(data.dir_list) || Array.isArray(data.file_list) || jBool(data, 'finish_flag'),
        '微云文件列表格式无效',
      );
      let added = 0;
      for (const folder of [true, false]) {
        const raw = data[folder ? 'dir_list' : 'file_list'];
        requireThat(raw == null || Array.isArray(raw), '微云文件列表格式无效');
        const entries = objects(raw);
        requireThat(raw == null || entries.length === raw.length, '微云文件列表包含无效项目');
        for (const entry of entries) {
          const id = jStr(entry, folder ? 'dir_key' : 'file_id');
          const name = jStr(entry, folder ? 'dir_name' : 'filename');
          requireThat(id && name, '微云文件信息不完整');
          if (ids.has(id)) continue;
          ids.add(id);
          added++;
          const hash = cloudChecksum('sha1', jStr(entry, 'file_sha'));
          result.push({
            id,
            name,
            displayName: null,
            isDirectory: folder,
            parentId,
            size: folder ? 0 : jInt(entry, 'file_size'),
            modifiedAt: personalCloudDate(jStr(entry, folder ? 'dir_mtime' : 'file_mtime')),
            token: JSON.stringify({ ppdir_key: jStr(data, 'pdir_key') }),
            thumbnailUrl: jStr(jObj(entry, 'ext_info'), 'thumb_url'),
            hashType: hash[0],
            hashValue: hash[1],
          });
        }
      }
      if (jBool(data, 'finish_flag')) {
        // 服务端的 total 包含被隐藏的条目，dir_list/file_list 里没有它们
        let visibleTotal = 0;
        for (const kind of ['dir', 'file']) {
          const total = jInt(data, `total_${kind}_count`);
          const hidden = jInt(data, `hide_${kind}_count`);
          requireThat(total >= 0 && hidden >= 0 && hidden <= total, '微云文件列表计数无效，请刷新重试');
          visibleTotal += total - hidden;
        }
        requireThat(result.length >= visibleTotal, '微云文件列表不完整，请刷新重试');
        return result;
      }
      requireThat(added > 0, '微云文件分页重复或不完整，请刷新重试');
    }
    throw new AppError('微云目录项目过多，请分目录打开');
  }

  // ───────── 取链（weiyun.dart:472 download） ─────────

  /** @param {import('../core/token_session').TokenSession} session @param {any} file */
  async downloadFile(session, file) {
    requireThat(!file.isDirectory && file.parentId, '微云文件信息不完整，请刷新列表');
    const data = await this.call(session, 'DiskFileBatchDownload', 2402, {
      file_list: [{ pdir_key: file.parentId, file_id: file.id }],
      download_type: 0,
    }, { read: true });
    const files = jList(data, 'file_list');
    requireThat(files.length === 1 && jInt(files[0], 'retcode') === 0, '微云未返回有效下载信息，请检查文件权限');
    const entry = files[0];
    const name = jStr(entry, 'cookie_name');
    const value = jStr(entry, 'cookie_value');
    requireThat(
      (!name && !value) || (/^[A-Za-z0-9_.-]+$/.test(name) && Boolean(value) && !/[;\r\n\x00]/.test(value)),
      '微云下载授权信息无效',
    );
    return {
      url: checkedCloudUrl(jStr(entry, 'download_url'), '微云下载地址无效'),
      fileName: file.name,
      expectedSize: file.size,
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
      headers: {
        'User-Agent': DESKTOP_UA,
        Referer: `${WEB}/`,
        ...(name ? { Cookie: `${name}=${value}` } : {}),
      },
      guestDownload: false,
      expiresAt: null,
      cleanupToken: null,
    };
  }

  // ───────── 服务接口 ─────────

  async shareResolve() {
    throw new AppError('腾讯微云暂不支持分享解析，请在网盘页登录后浏览个人文件', { code: 'unsupported_share' });
  }

  async shareList() {
    throw new AppError('腾讯微云暂不支持分享解析，请在网盘页登录后浏览个人文件', { code: 'unsupported_share' });
  }

  async shareFileUrl() {
    throw new AppError('腾讯微云暂不支持分享解析，请在网盘页登录后浏览个人文件', { code: 'unsupported_share' });
  }

  /** @param {{parent?: string, auth?: Record<string, any>|null}} args */
  async personalList({ parent = '', auth }) {
    if (auth == null) throw new LoginRequired('请先登录微云');
    const before = { ...auth };
    const session = await this.session(auth);
    let rootId = parent || session.field('rootId');
    if (!rootId) {
      await this.account(session);
      rootId = session.field('rootId');
    }
    const files = await this.list(session, rootId);
    return { files, authPatch: changedKeys(before, session.credential) };
  }

  /** @param {{file: any, auth?: Record<string, any>|null, forPlayback?: boolean}} args */
  async personalFileUrl({ file, auth }) {
    if (auth == null) throw new LoginRequired('请先登录微云');
    const before = { ...auth };
    const session = await this.session(auth);
    const spec = await this.downloadFile(session, file);
    return { ...spec, authPatch: changedKeys(before, session.credential) };
  }

  /** @param {{item: {url: string, password?: string}}} _args 微云没有 wenxi 探针 */
  async check(_args) {
    return 'unsupported';
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录腾讯微云', web: this.webLogin() };
      case 'cookie':
        return this.done(this.normalize(String(input.raw ?? '')));
      default:
        throw new AppError(`微云不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web':
        return this.finishWeb(input, data);
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  /** @param {any} input @param {Record<string, any>} data */
  async finishWeb(input, data) {
    const wr = input?.webResult ?? {};
    const captured = decode(typeof wr.value === 'string' ? wr.value : '');
    const cookie = mergeCookies([String(wr.cookies ?? ''), jStr(captured, 'cookie')]);
    const raw = encodeCaptured(cookie, captured);
    if (!plausibleWeiyun(raw)) {
      return { kind: 'web', message: '请在网页中登录腾讯微云', web: this.webLogin() };
    }
    data.raw = raw;
    return this.done(raw);
  }

  /** @param {string} raw */
  async done(raw) {
    const credential = this.browserUa.bindCredential('weiyun', weiyunFields(raw));
    const result = await this.authenticate(credential);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── probe ─────────

  /** @param {{auth: Record<string, any>|null}} args */
  async probe({ auth }) {
    if (auth == null) throw new LoginRequired('请先登录微云');
    const before = { ...auth };
    const session = await this.session(auth);
    const account = await this.account(session);
    return { ok: true, account, authPatch: changedKeys(before, session.credential) };
  }
}

/** 微云域识别（models.dart:115 fromHost：去 www 前缀后等于或以 .weiyun.com 结尾）。 @param {string} url */
function hostIsWeiyun(url) {
  try {
    const uri = new URL(url);
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return false;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    return host === 'weiyun.com' || host.endsWith('.weiyun.com');
  } catch {
    return false;
  }
}

module.exports = {
  WeiyunDriver,
  WEB,
  DESKTOP_UA,
  CAPTURE_SCRIPT,
  decode,
  cookieOf,
  capturedTokenInfo,
  capturedRequestHeader,
  csrfOf,
  encodeCaptured,
  weiyunFields,
  plausibleWeiyun,
  requestReady,
  cookieTokenInfo,
  personalCloudDate,
  changedKeys,
};
