'use strict';
// 蓝奏云驱动（网页爬取）。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/lanzou.dart           LanzouConnector（分享爬取/文件夹/个人盘）
//   lib/data/providers/lanzou_protocol.dart  LanzouPage + acw_sc__v2（见 lanzou_protocol.js）
//   lib/data/providers/lanzou_login.dart     LanzouPasswordLogin（见 lanzou_login.js）
//   lib/data/providers/uploads/lanzou_upload.dart  个人盘 doupload.php 通道
//   lib/domain/auth.dart                     WebLoginTarget.targets[lanzou] / plausible
// 无状态化（唯一偏差）：凭据与 15 分钟解析缓存改为进程内、随请求回 authPatch。
// 未移植：上传/删除/移动/重命名/建分享/listPage 分页通道（服务契约是一次列全）。
// wenxi 用 package:html 解析页面，本文件用正则等价实现（lanzo_protocol.js 尾注）。

const { createHash } = require('node:crypto');
const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { form, ifEmpty, jStr, jInt, jObj, objects, query } = require('../core/json');
const http = require('../core/http');
const { HttpResult } = require('../core/http');
const { guarded } = require('../core/retry');
const { LoginCookieJar } = require('../core/cookie_jar');
const { cookiePairs, mergeCookies, CONTROL } = require('../core/credentials');
const { DesktopBrowserUaPool, CloudBrowserUa } = require('../core/ua_pool');
const { LanzouPage, lanzouChallengeCookie } = require('./lanzou_protocol');
const { LanzouPasswordLogin } = require('./lanzou_login');

const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const PERSONAL_BASE = 'https://pc.woozooo.com';
const CACHE_LIFETIME_MS = 15 * 60 * 1000;
const HOST_PATTERN =
  /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*(?:lanzou[a-z0-9-]*|lan[zs]o[ux])\.(?:com|net|org|cn)$/;
const REDIRECTS = [301, 302, 303, 307, 308];
const isRedirect = (response) => REDIRECTS.includes(response.status);

class LanzouUaBlocked extends Error {
  constructor() {
    super('HTTP 403');
    this.name = 'LanzouUaBlocked';
  }
}
class LanzouLinkExpired extends Error {
  constructor() {
    super('link expired');
    this.name = 'LanzouLinkExpired';
  }
}

/** host → 本家（models.dart fromHost 的蓝奏分支）。 */
function isLanzouHost(host) {
  return HOST_PATTERN.test(String(host).toLowerCase().replace(/^www\./, ''));
}

/** 校验并规范下载/分享地址（lanzou.dart:820-843）：http 升 https、默认端口、无用户信息。 */
function downloadUri(value) {
  let uri = null;
  try {
    uri = new URL(String(value));
  } catch {
    uri = null;
  }
  requireThat(
    uri &&
      ['https:', 'http:'].includes(uri.protocol) &&
      uri.hostname.includes('.') &&
      !uri.username &&
      !uri.password &&
      (!uri.port || uri.port === '80' || uri.port === '443') &&
      !/[\x00-\x20\x7f]/.test(String(value)),
    '蓝奏返回了无效的下载地址',
  );
  if (uri.protocol === 'http:') {
    uri.protocol = 'https:';
    uri.port = '';
  }
  return uri;
}

function shareUri(value) {
  const uri = downloadUri(value);
  requireThat(isLanzouHost(uri.hostname), '不是有效的蓝奏分享地址');
  uri.hash = '';
  return uri;
}

/** 跳转地址规整（lanzou.dart:754-762）：去 hash、http→https。 */
function downloadUrl(value) {
  const uri = downloadUri(value);
  const prefix = /^https?:\/\/[^/?#]+/i.exec(String(value))[0];
  const suffix = String(value).substring(prefix.length).split('#')[0];
  return `${uri.origin}${suffix}`;
}

/** 相对跳转合并（lanzou.dart:784-818）。 */
function redirectUrl(base, location) {
  requireThat(location, '蓝奏下载跳转信息不完整');
  if (/^https?:\/\//i.test(location)) return downloadUrl(location);
  if (location.startsWith('//')) return downloadUrl(`https:${location}`);
  requireThat(!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(location), '蓝奏下载跳转地址无效');
  const origin = new URL(base).origin;
  const prefix = /^https?:\/\/[^/?#]+/i.exec(base)[0];
  const basePath = base.substring(prefix.length).split(/[?#]/)[0];
  if (location.startsWith('?')) return downloadUrl(`${origin}${basePath}${location}`);
  if (location.startsWith('#')) return downloadUrl(base);
  const tailIndex = location.search(/[?#]/);
  const path = tailIndex < 0 ? location : location.substring(0, tailIndex);
  const tail = tailIndex < 0 ? '' : location.substring(tailIndex);
  const directory = basePath.includes('/') ? basePath.substring(0, basePath.lastIndexOf('/') + 1) : '/';
  const merged = path.startsWith('/') ? path : `${directory}${path}`;
  const segments = [];
  for (const segment of merged.split('/')) {
    if (segment === '..') {
      if (segments.length > 1) segments.pop();
    } else if (segment !== '.') {
      segments.push(segment);
    }
  }
  if (merged.endsWith('/.') || merged.endsWith('/..')) segments.push('');
  return downloadUrl(`${origin}${segments.join('/')}${tail}`);
}

/** 下载接口端点校验（lanzou.dart:764-782）。 */
function downloadApiUri(referer, endpoint) {
  const uri = downloadUri(new URL(endpoint, referer).toString());
  requireThat(
    // wenxi 2.6.0 演进：白名单补 apifile2.woozooo.com（ lanzou.dart:764-782 分支版）
    (uri.origin === referer.origin || ['https://apifile.woozooo.com', 'https://apifile2.woozooo.com', 'https://apifile.lanzouw.com'].includes(uri.origin)) &&
      ['/ajaxm.php', '/ajaxfile.php', '/ajaxfiles.php'].includes(uri.pathname) &&
      !uri.hash &&
      (uri.searchParams.getAll('file').length === 1),
    '蓝奏下载接口地址异常，请重新解析',
  );
  return uri;
}

const entryName = (value) => {
  const name = String(value ?? '').replace(/[\x00-\x1f\x7f]/g, '').trim();
  requireThat(name && name.length <= 1024, '蓝奏未返回有效名称，请刷新列表');
  return name;
};

const cacheKey = (link) => createHash('sha256').update(JSON.stringify([link.url, link.passcode ?? ''])).digest('hex');

class LanzouTransport {
  /** @param {URL} share @param {import('../core/ua_pool').DesktopBrowserUaSession} identity @param {() => number} clock */
  constructor(share, identity, clock) {
    this.identity = identity;
    this.userAgent = identity.current.value;
    const host = share.hostname;
    this.cookies = new LoginCookieJar([host, host.split('.').slice(-2).join('.')], clock);
  }

  /** @param {URL} uri @param {URL} referer */
  headers(uri, referer) {
    const cookie = this.cookies.header(uri);
    return {
      'User-Agent': this.userAgent,
      Referer: referer.toString(),
      ...(cookie ? { Cookie: cookie } : {}),
    };
  }

  /** @param {URL} uri @param {string} name @param {string} value */
  cookie(uri, name, value) {
    this.cookies.allowedDomains.add(uri.hostname);
    this.cookies.absorb(uri, new HttpResult(200, '', { 'set-cookie': [`${name}=${value}; Path=/; Secure`] }));
  }

  /**
   * @param {string} method @param {URL} uri @param {URL} referer
   * @param {{body?: string|null, peek?: boolean, rawUrl?: string|null}} [options]
   */
  async request(method, uri, referer, { body = null, peek = false, rawUrl = null } = {}) {
    this.cookies.allowedDomains.add(uri.hostname);
    const target = rawUrl ?? uri.toString();
    const headers = {
      ...this.headers(uri, referer),
      ...(body !== null ? { Origin: referer.origin, 'X-Requested-With': 'XMLHttpRequest' } : {}),
    };
    let result;
    if (peek) {
      result = await http.peek(target, headers, { followRedirects: false });
    } else {
      const readPost =
        method === 'POST' && ['/ajaxm.php', '/ajaxfile.php', '/ajaxfiles.php', '/filemoreajax.php'].some((p) => uri.pathname.endsWith(p));
      const send = () =>
        http.request(method, target, {
          body: body ?? undefined,
          headers,
          contentType: body === null ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
          followRedirects: false,
        });
      result = readPost ? await guarded(send) : await send();
    }
    this.cookies.absorb(uri, result);
    return result;
  }

  /** 分享页抓取：跳转 + acw_sc__v2 挑战（lanzou.dart:1056-1081）。 */
  async page(start, referer) {
    let uri = start;
    const challenges = new Set();
    for (let attempt = 0; attempt < 8; attempt++) {
      const response = await this.request('GET', uri, referer);
      if (isRedirect(response)) {
        requireThat(response.header('location'), '蓝奏页面跳转信息不完整');
        uri = shareUri(new URL(response.header('location'), uri).toString());
        continue;
      }
      requireThat(Buffer.byteLength(response.body) <= 1024 * 1024, '蓝奏分享页面过大或异常');
      const challenge = lanzouChallengeCookie(response.body);
      if (challenge !== null) {
        requireThat(!challenges.has(uri.hostname), '蓝奏需要进一步验证，请在分享页完成验证后重试');
        challenges.add(uri.hostname);
        this.cookie(uri, 'acw_sc__v2', challenge);
        continue;
      }
      requireThat(response.status !== 429, '蓝奏请求过于频繁，请稍后再试');
      if (response.status === 403) throw new LanzouUaBlocked();
      requireThat(response.successful, '蓝奏分享页面无法访问，请确认链接后重试');
      return [uri, response];
    }
    throw new AppError('蓝奏页面跳转次数过多，请重新解析');
  }
}

class LanzouDriver {
  /**
   * @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function,
   *          delay?: (ms: number) => Promise<void>, pool?: DesktopBrowserUaPool, browser?: CloudBrowserUa,
   *          random?: () => number}} [deps]
   */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.delay = deps.delay ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.userAgents = deps.pool ?? new DesktopBrowserUaPool(deps.random);
    this.browser = deps.browser ?? new CloudBrowserUa(this.userAgents);
    /** @type {Map<string, {share: any, expires: number}>} */
    this.cache = new Map();
    /** @type {Map<string, any>} */
    this.folders = new Map();
  }

  meta() {
    return {
      id: 'lanzou',
      label: '蓝奏云',
      version: '0.1.0',
      loginModes: ['web', 'password', 'cookie'],
      supportsShare: true,
      shareRequiresAccount: false,
      downloadRequiresAccount: false,
      probeable: false,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/lanzou.dart',
          'lib/data/providers/lanzou_protocol.dart',
          'lib/data/providers/lanzou_login.dart',
          'lib/data/providers/uploads/lanzou_upload.dart（个人盘通道）',
          'lib/domain/auth.dart（WebLoginTarget/LinkParser 的 lanzou 分支）',
          'lib/data/desktop_browser_ua.dart（403 UA 池）',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[lanzou]）：采集四个 woozooo 域的 Cookie。 */
  webLogin() {
    return {
      url: 'https://pc.woozooo.com/account.php?action=login',
      allowedHosts: ['pc.woozooo.com', 'up.woozooo.com', 'woozooo.com', 'accounts.woozooo.com'],
      capture: 'cookie',
      cookieDomains: [
        'https://pc.woozooo.com',
        'https://up.woozooo.com',
        'https://woozooo.com',
        'https://accounts.woozooo.com',
      ],
      clearCookieDomains: [],
      userAgent: DESKTOP_UA,
      desktopMode: true,
      readyWhen: { type: 'cookie_has', names: ['ylogin', 'phpdisk_info'] },
    };
  }

  // ───────── 凭据（auth.dart 的 lanzou 分支） ─────────

  plausible(raw) {
    const cookie = String(raw ?? '');
    if (!cookie.trim() || CONTROL.test(cookie)) return false;
    const pairs = cookiePairs(cookie);
    return 'ylogin' in pairs && 'phpdisk_info' in pairs;
  }

  normalize(raw) {
    const value = String(raw ?? '')
      .trim()
      .replace(/^Cookie:/i, '')
      .trim();
    requireThat(this.plausible(value), '请粘贴蓝奏官网登录后的 Cookie，需包含 ylogin 和 phpdisk_info');
    return value;
  }

  // ───────── 分享链接 ─────────

  /** 链接主体最后一个非空路径段（auth.dart:578-579）。 */
  shareId(url) {
    let uri;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
    if (!isLanzouHost(uri.hostname)) return null;
    const segments = uri.pathname.split('/').filter((s) => s.trim());
    return segments.length ? segments[segments.length - 1] : null;
  }

  /** LinkParser._embeddedCode 的 lanzou 分支：提取码上限 12 位。 */
  passcodeFromUrl(url) {
    const codeKeys = ['pwd', 'pass', 'passcode', 'password'];
    const mapCode = (value) => {
      let v = String(value ?? '').trim().replace(/[\s\u3000\u00a0]+/g, '');
      if (v.length > 12) v = v.slice(0, 12);
      return v && !['http', 'https'].includes(v.toLowerCase()) ? v : null;
    };
    let uri;
    try {
      uri = new URL(url);
    } catch {
      return '';
    }
    // wenxi links.dart:438-447 键名全小写化后按 _codeKeys 查（PWD= 也命中）
    const lookup = (search) => {
      const lowered = {};
      for (const [k, v] of new URLSearchParams(search)) lowered[k.toLowerCase()] = v;
      for (const key of codeKeys) {
        const value = lowered[key];
        if (value != null) {
          const code = mapCode(value);
          if (code) return code;
        }
      }
      return '';
    };
    const code = lookup(uri.search.replace(/^\?/, ''));
    if (code) return code;
    const fragment = uri.hash.slice(1).trim();
    const qi = fragment.indexOf('?');
    if (qi >= 0) {
      const fragmentCode = lookup(fragment.slice(qi + 1));
      if (fragmentCode) return fragmentCode;
    }
    const raw = /[?&](?:pwd|pass|passcode|password)=([A-Za-z0-9]{1,12})/i.exec(url)?.[1];
    if (raw && !['http', 'https'].includes(raw.toLowerCase())) return raw;
    // legacy 键：lanzou 只认 accesscode
    for (const part of [uri.search.replace(/^\?/, ''), fragment.replace(/^[^?]*\??/, '')]) {
      for (const field of part.split('&')) {
        const split = field.indexOf('=');
        if (split <= 0 || field.slice(0, split).toLowerCase() !== 'accesscode') continue;
        const value = field.slice(split + 1);
        if (/^[A-Za-z0-9]{1,12}$/.test(value) && !['http', 'https'].includes(value.toLowerCase())) return value;
      }
    }
    if (qi < 0 && /^[A-Za-z0-9]{1,12}$/.test(fragment) && !['http', 'https'].includes(fragment.toLowerCase())) return fragment;
    return '';
  }

  // ───────── 分享爬取 ─────────

  /** @param {{url: string, shareId?: string|null, passcode?: string}} link */
  async landing(link, identity = null) {
    const uri = shareUri(link.url);
    requireThat(link.shareId && this.shareId(uri.toString()) === link.shareId, '蓝奏分享链接无效');
    let current = identity ?? this.userAgents.start();
    for (;;) {
      const transport = new LanzouTransport(uri, current, this.now);
      try {
        const [pageUri, response] = await transport.page(uri, uri);
        return { uri: pageUri, page: new LanzouPage(response.body), transport };
      } catch (e) {
        if (!(e instanceof LanzouUaBlocked)) throw e;
        if (!current.rotate()) throw new AppError('蓝奏分享页面被拦截（HTTP 403），请稍后重试');
      }
    }
  }

  /** @param {{url: string, shareId?: string|null, passcode?: string}} link */
  async resolveShare(link, landing = null) {
    let opened = landing ?? (await this.landing(link));
    for (;;) {
      try {
        return await this.resolveShareOpened(link, opened);
      } catch (e) {
        if (!(e instanceof LanzouUaBlocked)) throw e;
        const identity = opened.transport.identity;
        if (!identity.rotate()) throw new AppError('蓝奏解析服务响应异常（HTTP 403），请稍后重试');
        opened = await this.landing(link, identity);
      }
    }
  }

  /** 单文件解析：iframe 下载页 → ajaxm.php（lanzou.dart:102-224）。 */
  async resolveShareOpened(link, opened) {
    const pageUri = opened.uri;
    const page = opened.page;
    const transport = opened.transport;
    requireThat(!page.unavailable, '蓝奏文件已取消分享或不存在');
    if (page.passwordRequired) {
      requireThat((link.passcode ?? '') !== '', '此蓝奏分享需要提取码，请填写后重新解析');
    }
    let downloadPage = page;
    let referer = pageUri;
    if (!page.passwordRequired && page.iframe) {
      const frame = shareUri(new URL(page.iframe, pageUri).toString());
      requireThat(frame.origin === pageUri.origin, '蓝奏下载页面地址异常，请检查分享链接');
      const [frameUri, frameResponse] = await transport.page(frame, pageUri);
      downloadPage = new LanzouPage(frameResponse.body);
      referer = frameUri;
      requireThat(!downloadPage.unavailable, '蓝奏文件已取消分享或不存在');
    }
    const fields = downloadPage.parameters(link.passcode);
    const apis = [...new Set(downloadPage.ajaxUrls.map((endpoint) => downloadApiUri(referer, endpoint).toString()))];
    const primary = apis[0];
    requireThat(apis.length > 0 && apis.every((api) => new URL(api).pathname + new URL(api).search === new URL(primary).pathname + new URL(primary).search), '蓝奏下载接口文件信息不一致，请重新解析');
    let result = null;
    for (let attempt = 0; attempt < apis.length; attempt++) {
      const api = new URL(apis[attempt]);
      result = await transport.request('POST', api, referer, { body: form(fields) });
      // 官方页面提供两个接口域；仅主域被安全拦截时尝试备用一次，密码错与 429 绝不重放
      if (result.status !== 403) break;
    }
    if (result.status === 403) throw new LanzouUaBlocked();
    requireThat(result.status !== 429, '蓝奏请求过于频繁，请稍后再试');
    requireThat(result.successful, `蓝奏解析服务响应异常（HTTP ${result.status}），请稍后重试`);
    requireThat(Buffer.byteLength(result.body) <= 65536, '蓝奏解析服务返回内容过大，请稍后重试');
    let data;
    try {
      data = result.json;
    } catch {
      throw new AppError('蓝奏返回了验证页面，请稍后重试或在分享页完成验证');
    }
    if (jInt(data, 'zt') !== 1) {
      const info = jStr(data, 'inf');
      throw new AppError(
        /密码|提取码/.test(info)
          ? '蓝奏提取码错误，请检查后重新解析'
          : /不存在|取消|过期|删除/.test(info)
            ? '蓝奏文件已取消分享或不存在'
            : /频繁|次数|稍后/.test(info)
              ? '蓝奏请求过于频繁，请稍后再试'
              : '蓝奏解析失败，请确认分享链接和提取码后重试',
      );
    }
    const domain = downloadUri(jStr(data, 'dom'));
    const path = jStr(data, 'url');
    requireThat(
      domain.pathname.replaceAll('/', '') === '' &&
        !domain.search &&
        path &&
        path !== '0' &&
        path.length <= 8192 &&
        !/[\s\x00-\x1f]/.test(path) &&
        !path.startsWith('/') &&
        !path.includes('://'),
      '蓝奏未返回有效下载地址，请重新解析',
    );
    // 部分成功响应以 inf: 0 占位；只有真正的字符串文件名才能覆盖分享页元数据
    const info = data.inf;
    let name = typeof info === 'string' ? info.trim() : '';
    if (!name || name.length > 1024 || name.includes('<') || /^(?:0|1|null|undefined|true|false|ok|success|成功)$/i.test(name)) {
      name = ifEmpty(page.name, downloadPage.name);
    }
    requireThat(name, '蓝奏未返回文件名称，请重新解析');
    const share = {
      link,
      name: name.replace(/[\x00-\x1f\x7f]/g, ''),
      displaySize: page.displaySize,
      jump: downloadUrl(`${domain.origin}/file/${path}`),
      referer: new URL(`${pageUri.origin}/`),
      transport,
    };
    this.cache.delete(cacheKey(link));
    for (const [key, value] of this.cache) {
      if (!(this.now() < value.expires)) this.cache.delete(key);
    }
    while (this.cache.size >= 32) {
      this.cache.delete(this.cache.keys().next().value);
    }
    this.cache.set(cacheKey(link), { share, expires: this.now() + CACHE_LIFETIME_MS });
    return share;
  }

  cached(link) {
    for (const [key, value] of this.cache) {
      if (!(this.now() < value.expires)) this.cache.delete(key);
    }
    return this.cache.get(cacheKey(link))?.share ?? null;
  }

  // ───────── 文件夹 ─────────

  /** @param {any} session @param {string} parent */
  folderLink(session, parent) {
    const root = session.sourceLink;
    if (parent === session.rootId) return root;
    const uri = shareUri(parent);
    const id = this.shareId(uri.toString());
    requireThat(id !== null && !uri.search && !uri.hash, '蓝奏目录信息无效，请重新解析');
    return { url: uri.toString(), shareId: id, passcode: root.passcode };
  }

  folderKey(root, link) {
    return `${cacheKey(root)}:${cacheKey(link)}`;
  }

  cachedFolder(root, link) {
    for (const [key, value] of this.folders) {
      if (!(this.now() < value.expires)) this.folders.delete(key);
    }
    return this.folders.get(this.folderKey(root, link)) ?? null;
  }

  async folderPause(retries) {
    await this.delay(600 * (retries + 1));
  }

  /** @param {any} root @param {any} link @param {{initialList?: boolean, landing?: any, previous?: any}} [options] */
  async resolveFolder(root, link, { initialList = false, landing = null, previous = null } = {}) {
    let opened = previous?.landing ?? landing ?? (await this.landing(link));
    for (;;) {
      try {
        return await this.resolveFolderOpened(root, link, { initialList, landing: opened, previous });
      } catch (e) {
        if (!(e instanceof LanzouUaBlocked)) throw e;
        const identity = opened.transport.identity;
        if (!identity.rotate()) throw new AppError('蓝奏文件夹请求被拦截（HTTP 403），请稍后重试');
        opened = await this.landing(link, identity);
      }
    }
  }

  /** 文件夹列表：filemoreajax.php 翻页（lanzou.dart:356-534）。 */
  async resolveFolderOpened(root, link, { initialList = false, landing, previous = null } = {}) {
    const parent = this.folderId(link);
    const key = this.folderKey(root, link);
    if (previous === null) this.folders.delete(key);
    const pageUri = landing.uri;
    const page = landing.page;
    const transport = landing.transport;
    requireThat(!page.unavailable, '蓝奏文件夹已取消分享或不存在');
    const fields = page.folderParameters(link.passcode);
    /** @type {Map<string, any>} */
    const entries = new Map((previous?.files ?? []).map((file) => [file.id, file]));
    if (previous === null) {
      for (const child of page.subfolders) {
        requireThat(child.url, '蓝奏子文件夹信息不完整，请刷新列表');
        const childUri = shareUri(new URL(child.url, pageUri).toString());
        const id = this.shareId(childUri.toString());
        requireThat(id !== null, '蓝奏子文件夹地址无效，请刷新列表');
        const childId = `${childUri.origin}${childUri.pathname.replace(/\/+$/, '')}`;
        if (childId === parent) continue;
        entries.set(childId, {
          id: childId,
          name: entryName(child.name),
          displayName: null,
          isDirectory: true,
          size: 0,
          parentId: parent,
          token: childId,
          modifiedAt: '',
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        });
      }
    }
    requireThat(entries.size <= 10000, '蓝奏文件夹内容过多，请分批解析');
    const pageSize = page.folderPageSize;
    let pg = previous?.nextPage ?? 1;
    let retries = 0;
    let complete = false;
    while (pg <= 500) {
      if (pg > 1 || retries > 0) await this.folderPause(retries);
      const result = await transport.request('POST', new URL('/filemoreajax.php', pageUri), pageUri, {
        body: form({ ...fields, pg: String(pg) }),
      });
      if (result.status === 403) throw new LanzouUaBlocked();
      requireThat(result.status !== 429, '蓝奏请求过于频繁，请稍后再试');
      requireThat(result.successful && Buffer.byteLength(result.body) <= 1024 * 1024, '蓝奏文件夹列表响应异常，请稍后重试');
      let data;
      try {
        data = result.json;
      } catch {
        throw new AppError('蓝奏返回了验证页面，请稍后重试或在分享页完成验证');
      }
      const status = jInt(data, 'zt');
      if (status === 2) {
        complete = true;
        break;
      }
      if (status === 3) throw new AppError('蓝奏提取码错误，请检查后重新解析');
      if (status === 4) {
        requireThat(++retries <= 2, '蓝奏请求过于频繁，请稍后再试');
        continue;
      }
      requireThat(status === 1, '蓝奏文件夹解析失败，请确认分享链接和提取码后重试');
      requireThat(Array.isArray(data.text), '蓝奏文件夹列表格式异常，请刷新后重试');
      const rows = objects(data.text);
      requireThat(data.text.length <= 10000, '蓝奏文件夹内容过多，请分批解析');
      if (rows.length !== data.text.length) throw new AppError('蓝奏文件信息不完整，请刷新列表');
      if (rows.length === 0) {
        complete = true;
        break;
      }
      const previousCount = entries.size;
      for (const value of rows) {
        const reference = jStr(value, 'id');
        const address = reference.length <= 8192 ? /^(i[A-Za-z0-9]+)(?:\?[^\s\x00-\x1f\x7f#]*)?$/.exec(reference) : null;
        requireThat(
          address !== null && !/%(?![0-9a-fA-F]{2})/.test(reference),
          '蓝奏文件分享标识无效，请刷新列表',
        );
        const id = address[1];
        const file = {
          id,
          name: entryName(ifEmpty(jStr(value, 'name_all'), jStr(value, 'name'))),
          displayName: null,
          isDirectory: false,
          size: LanzouPage.sizeFromLabel(jStr(value, 'size')),
          parentId: parent,
          token: `${pageUri.origin}/${reference}`,
          modifiedAt: jStr(value, 'time'),
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        };
        const existing = entries.get(id);
        requireThat(
          existing === undefined || (existing.name === file.name && existing.size === file.size),
          '蓝奏文件夹内容正在变化，请刷新后重试',
        );
        entries.set(id, file);
      }
      requireThat(entries.size <= 10000, '蓝奏文件夹内容过多，请分批解析');
      requireThat(entries.size > previousCount, '蓝奏文件夹分页重复，请稍后刷新后重试');
      if (pageSize !== null && data.text.length < pageSize) {
        complete = true;
        break;
      }
      retries = 0;
      pg++;
    }
    requireThat(complete, '蓝奏文件夹页数过多，请分批解析');
    const folder = {
      name: entryName(page.folderName),
      files: [...entries.values()],
      landing,
      nextPage: pg,
      complete,
      expires: this.now() + CACHE_LIFETIME_MS,
      initialList,
    };
    for (const [k, value] of this.folders) {
      if (!(this.now() < value.expires)) this.folders.delete(k);
    }
    while (this.folders.size >= 32) {
      this.folders.delete(this.folders.keys().next().value);
    }
    this.folders.set(key, folder);
    return folder;
  }

  /** @param {any} link */
  folderId(link) {
    const uri = shareUri(link.url);
    requireThat(link.shareId && this.shareId(uri.toString()) === link.shareId, '蓝奏文件夹分享链接无效');
    return `${uri.origin}${uri.pathname.replace(/\/+$/, '')}`;
  }

  // ───────── 服务接口 ─────────

  /** @param {{url: string, password?: string, auth?: any}} args */
  async shareResolve({ url, password = '', auth = null }) {
    const link = { url, shareId: this.shareId(url), passcode: password || this.passcodeFromUrl(url) || undefined };
    requireThat(link.shareId, '不是蓝奏云分享链接');
    const landing = await this.landing(link);
    if (landing.page.isFolder) {
      const rootId = this.folderId(link);
      const folder = await this.resolveFolder(link, link, { initialList: true, landing });
      return {
        share: { mode: 'share', title: folder.name, rootId, sourceLink: link },
        files: folder.files,
        authPatch: {},
      };
    }
    const share = await this.resolveShare(link, landing);
    return {
      share: {
        mode: 'share',
        title: share.name,
        rootId: '0',
        metadata: { fileName: share.name, displaySize: String(share.displaySize) },
        sourceLink: link,
      },
      files: [
        {
          id: link.shareId,
          name: share.name,
          displayName: null,
          isDirectory: false,
          size: share.displaySize,
          parentId: '0',
          token: '',
          modifiedAt: '',
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        },
      ],
      authPatch: {},
    };
  }

  async shareList({ share, parent = '', auth = null }) {
    const root = share.sourceLink;
    requireThat(
      share.mode === 'share' && root && this.shareId(root.url) === root.shareId,
      '蓝奏分享会话已失效，请重新解析',
    );
    if (share.rootId !== '0') {
      const link = this.folderLink(share, parent || share.rootId);
      const cached = this.cachedFolder(root, link);
      // openShare 已取到并校验过首页；后续 list 是真实的刷新
      if (parent === share.rootId && cached?.initialList === true) {
        cached.initialList = false;
        if (!cached.complete) {
          return { files: (await this.resolveFolder(root, link, { previous: cached })).files, authPatch: {} };
        }
        return { files: cached.files, authPatch: {} };
      }
      return { files: (await this.resolveFolder(root, link)).files, authPatch: {} };
    }
    requireThat(parent === share.rootId, '单文件分享没有子目录');
    return {
      files: [
        {
          id: root.shareId,
          name: String(share.metadata?.fileName ?? ''),
          displayName: null,
          isDirectory: false,
          size: parseInt(share.metadata?.displaySize ?? '', 10) || 0,
          parentId: share.rootId,
          token: '',
          modifiedAt: '',
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        },
      ],
      authPatch: {},
    };
  }

  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    requireThat(!file.isDirectory, '请选择蓝奏文件夹中的文件下载');
    const root = share.sourceLink;
    requireThat(root && this.shareId(root.url) === root.shareId, '蓝奏分享会话已失效，请重新解析');
    const fromFolder = share.rootId !== '0';
    let link = root;
    if (fromFolder) {
      const parentLink = this.folderLink(share, file.parentId);
      let folder = this.cachedFolder(root, parentLink) ?? (await this.resolveFolder(root, parentLink));
      if (!folder.complete && !folder.files.some((item) => item.id === file.id)) {
        folder = await this.resolveFolder(root, parentLink, { previous: folder });
      }
      const member = folder.files.find((item) => !item.isDirectory && item.id === file.id);
      requireThat(member !== undefined, '蓝奏源文件已移动或失效，请刷新列表');
      requireThat(file.size === 0 || member.size === 0 || file.size === member.size, '蓝奏源文件已变化，请重新解析');
      link = { url: member.token, shareId: member.id, passcode: root.passcode };
    } else {
      requireThat(file.id === link.shareId, '蓝奏分享文件不匹配，请刷新列表');
    }
    let resolved = this.cached(link) ?? (await this.resolveShare(link));
    for (let attempt = 0; attempt < 2; attempt++) {
      requireThat(
        fromFolder || file.size === 0 || resolved.displaySize === 0 || file.size === resolved.displaySize,
        '蓝奏源文件已变化，请重新解析',
      );
      try {
        const [url, size] = await this.downloadTarget(resolved);
        return {
          url,
          headers: resolved.transport.headers(new URL(url), resolved.referer),
          fileName: resolved.name,
          expectedSize: size,
          checksumType: null,
          checksumValue: null,
          guestDownload: true,
          expiresAt: null,
          cleanupToken: null,
          authPatch: {},
        };
      } catch (e) {
        if (!(e instanceof LanzouLinkExpired)) throw e;
        this.cache.delete(cacheKey(link));
        if (attempt === 1) throw new AppError('蓝奏下载地址已失效，请稍后重新解析');
        resolved = await this.resolveShare(link);
      }
    }
    throw new AppError('蓝奏下载地址获取失败');
  }

  /** 种 down_ip=1 → 跟跳 → 确认页表单（lanzou.dart:1109-1198）。 */
  async downloadTarget(share) {
    let url = share.jump;
    const visited = new Set();
    const challenges = new Set();
    const confirmations = new Set();
    share.transport.cookie(new URL(share.jump), 'down_ip', '1');
    for (let attempt = 0; attempt < 8; attempt++) {
      const uri = new URL(url);
      requireThat(!visited.has(url), '蓝奏下载地址循环跳转，请重新解析');
      visited.add(url);
      let response = await share.transport.request('HEAD', uri, share.referer, { rawUrl: url });
      requireThat(response.status !== 429, '蓝奏下载请求过于频繁，请稍后再试');
      if (!isRedirect(response) && (!response.successful || LanzouDriver.isHtml(response) || !response.header('content-type'))) {
        // 部分落地/CDN 服务器拒绝 HEAD；限量 GET 兜底
        response = await share.transport.request('GET', uri, share.referer, { peek: true, rawUrl: url });
      }
      if (isRedirect(response)) {
        requireThat(response.header('location'), '蓝奏下载跳转信息不完整');
        url = redirectUrl(url, response.header('location'));
        continue;
      }
      if ([403, 404, 410].includes(response.status)) throw new LanzouLinkExpired();
      requireThat(response.status !== 429, '蓝奏下载请求过于频繁，请稍后再试');
      requireThat(response.successful, '蓝奏下载地址暂时不可用，请稍后重试');
      const challenge = lanzouChallengeCookie(response.body);
      if (challenge !== null) {
        requireThat(!challenges.has(uri.hostname), '蓝奏需要进一步验证，请在分享页完成验证后重试');
        challenges.add(uri.hostname);
        share.transport.cookie(uri, 'acw_sc__v2', challenge);
        visited.delete(url);
        continue;
      }
      if (LanzouDriver.isHtml(response)) {
        const fields = new LanzouPage(response.body).downloadConfirmation;
        requireThat(fields !== null && !confirmations.has(uri.hostname), '蓝奏返回的是验证页面，未创建下载任务，请在分享页完成验证后重试');
        confirmations.add(uri.hostname);
        // 节点页面两秒后才出现该按钮；遵守同样的延迟再提交时限表单
        await this.delay(2000);
        const confirmation = await share.transport.request('POST', new URL('ajax.php', uri), uri, { body: form(fields) });
        requireThat(confirmation.successful && Buffer.byteLength(confirmation.body) <= 65536, '蓝奏下载验证服务暂时不可用，请稍后重试');
        let checked;
        try {
          checked = confirmation.json;
        } catch {
          throw new AppError('蓝奏需要进一步验证，请在分享页完成验证后重试');
        }
        requireThat(jInt(checked, 'zt') === 1 && jStr(checked, 'url'), '蓝奏需要进一步验证，请在分享页完成验证后重试');
        requireThat(jStr(checked, 'url') !== '?SignError', '蓝奏下载验证已过期，请重新解析');
        url = redirectUrl(url, jStr(checked, 'url'));
        continue;
      }
      const range = /^bytes\s+\d+-\d+\/(\d+)$/i.exec(response.header('content-range'));
      const size = range
        ? parseInt(range[1], 10) || 0
        : response.status === 200
          ? parseInt(response.header('content-length'), 10) || 0
          : 0;
      return [url, size > 0 ? size : 0];
    }
    throw new AppError('蓝奏下载跳转次数过多，请重新解析');
  }

  static isHtml(response) {
    return (
      !/attachment|filename\s*=/i.test(response.header('content-disposition')) &&
      (response.header('content-type').toLowerCase().includes('text/html') ||
        /^\s*(?:<!doctype\s+html|<html|<script)/i.test(response.body))
    );
  }

  // ───────── 个人盘（uploads/lanzou_upload.dart 的通道） ─────────

  async authenticate(credential) {
    const context = await this.personalContext(credential ?? {});
    if (context.verifiedFiles === null) await this.verifyAccountFiles(context);
    const uid = context.parameters.uid;
    return {
      credentials: { ...credential, primary: context.cookie, userId: uid },
      account: { name: '蓝奏云用户' },
    };
  }

  /** 个人盘请求：吸收 ylogin/phpdisk_info/acw_sc__v2 刷新（lanzou_upload.dart:19-61）。 */
  async accountRequest(context, method, url, { body, contentType } = {}) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const { response } = await this.browser.send(
        'lanzou',
        method,
        url,
        context.headers,
        (address, sent) =>
          http.request(method, address, {
            body: body ?? undefined,
            headers: sent,
            contentType: contentType ?? undefined,
            followRedirects: false,
          }),
        { credential: { primary: context.cookie }, read: true },
      );
      const renewed = [];
      for (const raw of response.setCookies()) {
        const pair = raw.split(';')[0];
        const name = pair.split('=')[0].trim();
        if (['ylogin', 'phpdisk_info', 'acw_sc__v2'].includes(name) && !/[\x00-\x1f\x7f]/.test(pair)) {
          renewed.push(pair);
        }
      }
      context.cookie = mergeCookies([...renewed, context.cookie]);
      context.headers.Cookie = context.cookie;
      const challenge = lanzouChallengeCookie(response.body);
      if (challenge === null) return response;
      requireThat(attempt === 0, '蓝奏需要网页验证，请重新网页登录');
      context.cookie = mergeCookies([`acw_sc__v2=${challenge}`, context.cookie]);
      context.headers.Cookie = context.cookie;
    }
    throw new AppError('蓝奏请求失败');
  }

  /** @param {Record<string, any>} credential */
  async personalContext(credential) {
    const cookie = this.normalize(credential.primary ?? '');
    const context = {
      cookie,
      headers: {
        Cookie: cookie,
        'User-Agent': DESKTOP_UA,
        Referer: `${PERSONAL_BASE}/mydisk.php`,
        Origin: PERSONAL_BASE,
      },
      parameters: {},
      verifiedFiles: null,
    };
    const response = await this.accountRequest(context, 'GET', `${PERSONAL_BASE}/mydisk.php?item=files&action=index`);
    if (!response.successful) throw new LoginRequired('蓝奏登录已过期，请重新网页登录');
    try {
      context.parameters = new LanzouPage(response.body).accountParameters;
    } catch {
      // 已登录浏览器给 HTTP 客户端返回的盘面文档可能不同；文件 API 也认 Cookie
      context.verifiedFiles = await this.verifyAccountFiles(context);
      const userId = cookiePairs(context.cookie).ylogin ?? '';
      requireThat(/^\d{1,20}$/.test(userId), '蓝奏文件权限验证成功，但账号标识不完整，请刷新网页登录后再检测');
      context.parameters = { uid: userId };
    }
    return context;
  }

  async verifyAccountFiles(context) {
    const files = await this.accountCall(context, { task: 5, folder_id: '-1', pg: 1 }, { listing: true });
    requireThat(jInt(files, 'zt') === 2 || Array.isArray(files.text), '蓝奏未返回有效文件列表，请在网页进入「我的文件」后重新检测');
    return files;
  }

  /** @param {import('../core/http').HttpResult} response */
  accountChecked(response, { listing = false } = {}) {
    if (response.status === 401 || response.status === 403) {
      throw new LoginRequired('蓝奏登录已过期，请重新网页登录');
    }
    if (response.status === 405 || response.status === 429) {
      throw new AppError('蓝奏暂时拒绝此操作，请稍后重试或在官网检查文件状态');
    }
    const data = response.json;
    const status = jInt(data, 'zt');
    if (status === 9 || response.status === 401) {
      throw new LoginRequired('蓝奏登录已过期，请重新网页登录');
    }
    const detail =
      typeof data.info === 'string'
        ? jStr(data, 'info').replace(/<[^>]*>/g, '').trim()
        : '';
    requireThat(
      response.successful && (status === 1 || (listing && status === 2)),
      status === 4
        ? '蓝奏请求频繁，请稍后重试'
        : detail && detail.length <= 300
          ? `蓝奏：${detail}`
          : `蓝奏文件操作失败（${status}），请在官网检查权限和文件类型`,
    );
    return data;
  }

  async accountCall(context, fields, { listing = false } = {}) {
    return this.accountChecked(
      await this.accountRequest(context, 'POST', query(`${PERSONAL_BASE}/doupload.php`, context.parameters), {
        body: form(fields),
        contentType: 'application/x-www-form-urlencoded; charset=utf-8',
      }),
      { listing },
    );
  }

  /** 'd123' / 'f456' / '-1' → 目录标识（lanzou_upload.dart:153-157）。 */
  personalId(value) {
    const id = String(value ?? '').replace(/^[df]:/, '');
    requireThat(/^(?:-1|[0-9]{1,24})$/.test(id), '蓝奏目录或文件标识无效');
    return id;
  }

  accountFile(value, parent, folder) {
    const id = ifEmpty(jStr(value, folder ? 'fol_id' : 'id'), jStr(value, 'id'));
    const name = ifEmpty(jStr(value, folder ? 'name' : 'name_all'), jStr(value, 'name'));
    requireThat(id && name, '蓝奏文件信息不完整');
    const raw = jStr(value, 'size').trim();
    const match = /^([\d.]+)\s*([KMGT]?)/i.exec(raw);
    const size = match
      ? Math.round((parseFloat(match[1]) || 0) * 1024 ** Math.max(0, ['', 'K', 'M', 'G', 'T'].indexOf(match[2].toUpperCase())))
      : 0;
    return {
      id: `${folder ? 'd' : 'f'}:${this.personalId(id)}`,
      name,
      displayName: null,
      isDirectory: folder === true,
      size: folder === true ? 0 : size,
      parentId: parent,
      token: '',
      modifiedAt: jStr(value, 'time'),
      thumbnailUrl: '',
      hashType: null,
      hashValue: null,
    };
  }

  async personalList({ parent = '-1', auth }) {
    if (auth == null) throw new LoginRequired('请先登录蓝奏云');
    const context = await this.personalContext(auth);
    const folderId = this.personalId(parent);
    const folders = await this.accountCall(context, { task: 47, folder_id: folderId }, { listing: true });
    const result = objects(folders.text).map((item) => this.accountFile(item, parent, true));
    const seen = new Set(result.map((f) => f.id));
    for (let page = 1; page <= 1000; page++) {
      const response = await this.accountCall(context, { task: 5, folder_id: folderId, pg: page }, { listing: true });
      const entries = objects(response.text);
      if (!entries.length) return { files: result, authPatch: { primary: context.cookie } };
      let count = 0;
      for (const item of entries) {
        const file = this.accountFile(item, parent, false);
        if (!seen.has(file.id)) {
          seen.add(file.id);
          result.push(file);
          count++;
        }
      }
      requireThat(count > 0, '蓝奏文件分页重复，请刷新后重试');
    }
    throw new AppError('蓝奏目录文件过多，请分目录打开');
  }

  /** 个人文件 → 分享链接（lanzou_upload.dart:391-411）。 */
  async personalShare(file, credential) {
    const context = await this.personalContext(credential);
    const info = jObj(
      await this.accountCall(context, file.isDirectory ? { task: 18, folder_id: this.personalId(file.id) } : { task: 22, file_id: this.personalId(file.id) }),
      'info',
    );
    const raw = jStr(info, file.isDirectory ? 'new_url' : 'f_id');
    requireThat(raw, '蓝奏未返回文件访问链接');
    let base = ifEmpty(jStr(info, 'is_newd'), 'https://pan.lanzoui.com');
    if (!base.includes('://')) base = `https://${base}`;
    const url =
      /^https?:\/\//.test(raw) ? raw : `${shareUri(base).origin}/${raw.replace(/^\//, '')}`;
    const uri = shareUri(url);
    const shareId = this.shareId(uri.toString());
    requireThat(shareId !== null, '蓝奏返回的文件链接无效');
    return { url: uri.toString(), shareId, passcode: jStr(info, 'pwd') || undefined };
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    if (auth == null) throw new LoginRequired('请先登录蓝奏云');
    requireThat(!file.isDirectory, '请选择要下载的文件');
    const link = await this.personalShare(file, auth);
    const { share, files } = await this.shareResolve({ url: link.url, password: link.passcode ?? '' });
    const shared = (await this.shareList({ share, parent: share.rootId })).files;
    requireThat(shared.length === 1 && !shared[0].isDirectory, '蓝奏下载文件信息无效');
    const spec = await this.shareFileUrl({ share, file: shared[0] });
    return { ...spec, fileName: file.name };
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录蓝奏云', web: this.webLogin() };
      case 'cookie':
        return this.done({ primary: this.normalize(input.raw ?? '') });
      case 'password': {
        const username = String(input.username ?? '');
        const password = String(input.password ?? '');
        const credential = await new LanzouPasswordLogin(this.browser, () => new Date(this.now())).submit(username, password);
        return this.done(credential);
      }
      default:
        throw new AppError(`蓝奏云不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  async loginPoll({ input = {} }) {
    const raw = input?.webResult?.cookies ?? '';
    if (typeof raw !== 'string' || !this.plausible(raw)) {
      return { kind: 'web', message: '请在网页中登录蓝奏云', web: this.webLogin() };
    }
    return this.done({ primary: this.normalize(raw) });
  }

  async done(credentials) {
    const result = await this.authenticate(credentials);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 不支持的能力 ─────────

  /** wenxi 无蓝奏探针；probe 退化为账号校验（cloud_repository account 的等价）。 */
  async probe({ auth }) {
    const result = await this.authenticate(auth ?? {});
    return { ok: true, account: result.account, authPatch: {} };
  }

  async check() {
    return 'unsupported';
  }
}

module.exports = { LanzouDriver };
