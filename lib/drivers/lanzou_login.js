'use strict';
// 蓝奏云账号密码登录。移植自 wenxi lib/data/providers/lanzou_login.dart（每次登录一个
// 独立 cookie 罐，与已保存账号隔离；跟随 ≤8 跳直到 Cookie 含 ylogin + phpdisk_info）。

const { AppError, requireThat } = require('../core/errors');
const { form } = require('../core/json');
const http = require('../core/http');
const { HttpResult } = require('../core/http');
const { LoginCookieJar } = require('../core/cookie_jar');
const { cookiePairs, mergeCookies } = require('../core/credentials');
const { LanzouPage, lanzouChallengeCookie } = require('./lanzou_protocol');

const DOMAINS = ['woozooo.com', 'accounts.woozooo.com', 'pc.woozooo.com', 'up.woozooo.com'];
const ENTRY = 'https://accounts.woozooo.com/accounts.php?action=login&ref=pc.woozooo.com';
const DISK = 'https://pc.woozooo.com/mydisk.php';

class LanzouPasswordLogin {
  /** @param {CloudBrowserUa} browser @param {() => number} [clock] */
  constructor(browser, clock = Date.now) {
    this.browser = browser;
    this.cookies = new LoginCookieJar(DOMAINS, clock);
  }

  /** @returns {Promise<{primary: string, authType: string, username: string, password: string}>} */
  async submit(username, password) {
    username = String(username ?? '').trim();
    requireThat(username && username.length <= 100, '请输入蓝奏云账号');
    requireThat(password.length >= 6 && password.length <= 1024, '请输入正确的蓝奏云密码（至少 6 位）');
    try {
      await this.request('GET', ENTRY, ENTRY);
      const response = await this.request('POST', 'https://accounts.woozooo.com/accounts.php', ENTRY, {
        body: form({ task: 'uselogin', username, password, ref: 'pc.woozooo.com' }),
      });
      let data;
      try {
        data = response.json;
      } catch {
        throw new AppError('蓝奏登录需要网页验证，请切换网页登录后完成验证');
      }
      requireThat('zt' in data, '蓝奏登录响应异常，请稍后重试或切换网页登录');
      if (Number(data.zt) !== 1) {
        const detail = String(data.msgs ?? '');
        throw new AppError(
          /频繁|次数|稍后|限制/.test(detail)
            ? '蓝奏登录请求频繁，请稍后重试'
            : /验证|安全|滑块/.test(detail)
              ? '蓝奏登录需要网页验证，请切换网页登录后完成验证'
              : '蓝奏账号或密码错误，请检查后重试',
        );
      }
      const callback = String(data.msgs ?? '').trim();
      requireThat(callback, '蓝奏未返回登录跳转地址，请切换网页登录');
      let uri = this.checked(new URL(callback, ENTRY));
      let referer = ENTRY;
      for (let step = 0; step < 8; step++) {
        const page = await this.request('GET', uri, referer);
        const cookie = this.cookies.header(new URL(DISK));
        if (LanzouPasswordLogin.cookieReady(cookie)) {
          return { primary: cookie, authType: 'passwordCookie', username, password };
        }
        const next = LanzouPasswordLogin.redirect(page);
        requireThat(next !== null, '蓝奏登录尚未完成，请切换网页登录后进入「我的文件」');
        referer = uri.toString();
        uri = this.checked(new URL(next, uri));
      }
      throw new AppError('蓝奏登录跳转次数过多，请切换网页登录');
    } finally {
      this.cookies.clear();
    }
  }

  /** Cookie 是否已具备登录态（auth.dart:852-860 的判据）。 */
  static cookieReady(cookie) {
    const pairs = cookiePairs(cookie);
    return 'ylogin' in pairs && 'phpdisk_info' in pairs;
  }

  /** @param {URL} uri */
  checked(uri) {
    requireThat(
      uri.protocol === 'https:' &&
        DOMAINS.includes(uri.hostname) &&
        !uri.username &&
        !uri.password &&
        (!uri.port || Number(uri.port) === 443),
      '蓝奏登录跳转地址异常，请切换网页登录',
    );
    return uri;
  }

  /**
   * @param {string} method @param {string|URL} uri @param {string|URL} referer
   * @param {{body?: string}} [options]
   */
  async request(method, uri, referer, { body } = {}) {
    const target = typeof uri === 'string' ? new URL(uri) : uri;
    this.checked(target);
    for (let attempt = 0; attempt < 2; attempt++) {
      const cookie = this.cookies.header(target);
      const { response } = await this.browser.send(
        'lanzou',
        method,
        target.toString(),
        {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
          Referer: typeof referer === 'string' ? referer : referer.toString(),
          ...(cookie ? { Cookie: cookie } : {}),
          ...(body !== undefined ? { Origin: new URL(ENTRY).origin, 'X-Requested-With': 'XMLHttpRequest' } : {}),
        },
        (address, sent) =>
          http.request(method, address, {
            body,
            headers: sent,
            contentType: body === undefined ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
            followRedirects: false,
          }),
        { credential: null, read: false },
      );
      requireThat(Buffer.byteLength(response.body) <= 1024 * 1024, '蓝奏登录响应异常，请切换网页登录');
      requireThat(response.status !== 429, '蓝奏登录请求频繁，请稍后重试');
      requireThat(
        response.successful || [301, 302, 303, 307, 308].includes(response.status),
        '蓝奏登录服务暂不可用，请稍后重试或切换网页登录',
      );
      this.cookies.absorb(target, response);
      const challenge = lanzouChallengeCookie(response.body);
      if (challenge === null) return response;
      requireThat(attempt === 0, '蓝奏登录需要网页验证，请切换网页登录后完成验证');
      this.cookies.absorb(target, new HttpResult(200, '', { 'set-cookie': [`acw_sc__v2=${challenge}; Path=/; Secure`] }));
    }
    throw new AppError('蓝奏登录需要网页验证，请切换网页登录');
  }

  /** 只读取字面量跳转，绝不执行登录页的 JS（lanzou_login.dart:147-166）。 */
  static redirect(response) {
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.header('location').trim();
      return location || null;
    }
    const script = new LanzouPage(response.body).script;
    const match =
      /\b(?:(?:window|document|top|self)\s*\.\s*)?location\s*(?:\.\s*href\s*)?=\s*(['"])(.*?)\1/.exec(script) ??
      /\b(?:(?:window|document|top|self)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(\s*(['"])(.*?)\1/.exec(script);
    const target = match?.[2]?.replaceAll('\\/', '/').replaceAll('&amp;', '&');
    return target || null;
  }
}

module.exports = { LanzouPasswordLogin, DOMAINS, ENTRY, DISK, mergeCookies };
