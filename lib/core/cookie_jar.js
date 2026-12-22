'use strict';
// 对应 wenxi lib/data/login_cookies.dart：单次登录用的内存 cookie 罐，
// 与已保存账号隔离，只接受显式白名单域名。

const CONTROL = /[\r\n\x00]/;

class LoginCookie {
  /**
   * @param {string} name @param {string} value @param {string} domain
   * @param {string} path @param {boolean} hostOnly @param {boolean} secure
   * @param {number|null} expiresAt 毫秒时间戳
   */
  constructor(name, value, domain, path, hostOnly, secure, expiresAt) {
    Object.assign(this, { name, value, domain, path, hostOnly, secure, expiresAt });
  }
}

/** 解析单条 Set-Cookie 的 name/value 与属性（对应 Cookie.fromSetCookieValue）。 */
function parseSetCookie(raw) {
  const segments = raw.split(';');
  const first = segments.shift() ?? '';
  const eq = first.indexOf('=');
  if (eq <= 0) throw new Error('malformed');
  const name = first.slice(0, eq).trim();
  const value = first.slice(eq + 1).trim();
  if (!name) throw new Error('malformed');
  let domain = '';
  let path = '';
  let expires = null;
  let maxAge = null;
  let secure = false;
  for (const seg of segments) {
    const i = seg.indexOf('=');
    const key = (i < 0 ? seg : seg.slice(0, i)).trim().toLowerCase();
    const attr = i < 0 ? '' : seg.slice(i + 1).trim();
    if (key === 'domain') domain = attr;
    else if (key === 'path') path = attr;
    else if (key === 'secure') secure = true;
    else if (key === 'max-age') {
      const n = Number(attr);
      if (!Number.isNaN(n)) maxAge = n;
    } else if (key === 'expires') {
      const t = Date.parse(attr);
      if (!Number.isNaN(t)) expires = t;
    }
  }
  return { name, value, domain, path, expires, maxAge, secure };
}

class LoginCookieJar {
  /**
   * @param {string[]} allowedDomains
   * @param {() => number} [clock] 毫秒
   */
  constructor(allowedDomains, clock = Date.now) {
    this.allowedDomains = new Set(allowedDomains);
    this.clock = clock;
    /** @type {LoginCookie[]} */
    this.cookies = [];
  }

  /** @param {URL} source @param {import('./http').HttpResult} response */
  absorb(source, response) {
    const now = this.clock();
    for (const raw of response.setCookies()) {
      if (raw.length > 8192 || CONTROL.test(raw)) continue;
      let cookie;
      try {
        cookie = parseSetCookie(raw);
      } catch {
        continue; // 可选 cookie 格式错不应破坏本次登录
      }
      const hostOnly = !cookie.domain;
      const domain = hostOnly ? source.hostname : cookie.domain.toLowerCase().replace(/^\./, '');
      if (
        !this.allowedDomains.has(domain) ||
        (source.hostname !== domain && !source.hostname.endsWith(`.${domain}`))
      ) {
        continue;
      }
      const path =
        cookie.path.startsWith('/') ? cookie.path : defaultPath(source.pathname);
      this.cookies = this.cookies.filter(
        (c) => !(c.name === cookie.name && c.domain === domain && c.path === path),
      );
      const expiresAt =
        cookie.maxAge !== null
          ? now + Math.min(Math.max(cookie.maxAge, -1), 31536000) * 1000
          : cookie.expires;
      if (!cookie.value || (expiresAt !== null && expiresAt <= now)) continue;
      if (this.cookies.length >= 64) continue;
      this.cookies.push(new LoginCookie(cookie.name, cookie.value, domain, path, hostOnly, cookie.secure, expiresAt));
    }
  }

  /** @param {URL} target */
  header(target) {
    const now = this.clock();
    const path = target.pathname || '/';
    this.cookies = this.cookies.filter((c) => c.expiresAt === null || c.expiresAt > now);
    const matches = this.cookies
      .filter(
        (c) =>
          (target.hostname === c.domain || (!c.hostOnly && target.hostname.endsWith(`.${c.domain}`))) &&
          (!c.secure || target.protocol === 'https:') &&
          (path === c.path || path.startsWith(c.path.endsWith('/') ? c.path : `${c.path}/`)),
      )
      .sort((a, b) => b.path.length - a.path.length);
    return matches.map((c) => `${c.name}=${c.value}`).join('; ');
  }

  clear() {
    this.cookies = [];
  }
}

/** 对应 dart:io Cookie.path 缺省推导。 */
function defaultPath(pathname) {
  const idx = pathname.lastIndexOf('/');
  return idx <= 0 ? '/' : pathname.slice(0, idx);
}

module.exports = { LoginCookieJar, parseSetCookie };
