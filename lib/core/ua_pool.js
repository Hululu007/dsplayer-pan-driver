'use strict';
// 对应 wenxi lib/data/desktop_browser_ua.dart（UA 池）与 lib/data/cloud_browser_ua.dart
// （CloudBrowserUa：只替换「普通浏览器 UA」，各家客户端身份与下发的下载头不受影响；
// 匿名读请求被 WAF 拦截时换 UA 重试）。无状态化：选中的 UA 存在凭据字段
// browserUserAgent 里（由 authPatch 带回），不再有 store.secret。

const WINDOWS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)';
const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)';
const LINUX = 'Mozilla/5.0 (X11; Linux x86_64)';
const WEBKIT = 'AppleWebKit/537.36 (KHTML, like Gecko)';

const chrome = (os, v) => `${os} ${WEBKIT} Chrome/${v}.0.0.0 Safari/537.36`;
const edge = (os, v) => `${os} ${WEBKIT} Chrome/${v}.0.0.0 Safari/537.36 Edg/${v}.0.0.0`;
const firefox = (os) => `${os}; rv:145.0) Gecko/20100101 Firefox/145.0`;

/** @type {{value: string, model: string, version: string}[]} */
const BUILT_IN = [
  { value: chrome(WINDOWS, '153'), model: 'chrome', version: '153' },
  { value: chrome(WINDOWS, '152'), model: 'chrome', version: '152' },
  { value: chrome(MAC, '153'), model: 'chrome', version: '153' },
  { value: chrome(MAC, '152'), model: 'chrome', version: '152' },
  { value: chrome(LINUX, '153'), model: 'chrome', version: '153' },
  { value: chrome(LINUX, '152'), model: 'chrome', version: '152' },
  { value: edge(WINDOWS, '153'), model: 'edge', version: '153' },
  { value: edge(WINDOWS, '152'), model: 'edge', version: '152' },
  { value: edge(MAC, '153'), model: 'edge', version: '153' },
  { value: firefox(WINDOWS), model: 'firefox', version: '145' },
  // wenxi 的 Firefox/macOS 条目写的是「Mac OS X 10.15」，与其余 Chrome 条目的 10_15_7 不同
  { value: firefox('Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15)'), model: 'firefox', version: '145' },
  { value: firefox(LINUX), model: 'firefox', version: '145' },
];

/** 无放回抽取，抽空后重洗（对应 DesktopBrowserUaPool）。 */
class DesktopBrowserUaPool {
  /** @param {() => number} [random] 返回 [0,1) */
  constructor(random = Math.random) {
    this.random = random;
    /** @type {typeof BUILT_IN} */
    this.remaining = [];
  }

  /**
   * @param {{excluding?: Set<string>}} [options]
   * @returns {{value: string, model: string, version: string}}
   */
  next({ excluding = new Set() } = {}) {
    const usable = (list) => list.some((ua) => !excluding.has(ua.value));
    if (!usable(this.remaining)) {
      this.remaining = [...BUILT_IN];
      for (let i = this.remaining.length - 1; i > 0; i--) {
        const j = Math.floor(this.random() * (i + 1));
        [this.remaining[i], this.remaining[j]] = [this.remaining[j], this.remaining[i]];
      }
    }
    const index = this.remaining.map((ua) => !excluding.has(ua.value)).lastIndexOf(true);
    return this.remaining.splice(index, 1)[0];
  }

  start() {
    return new DesktopBrowserUaSession(this);
  }
}

/** 选中的身份在一条请求链内保持不变（对应 DesktopBrowserUaSession）。 */
class DesktopBrowserUaSession {
  /** @param {DesktopBrowserUaPool} pool */
  constructor(pool) {
    this.pool = pool;
    this.current = pool.next();
    this.used = new Set([this.current.value]);
  }

  rotate() {
    if (this.used.size >= 3) return false;
    this.current = this.pool.next({ excluding: this.used });
    this.used.add(this.current.value);
    return true;
  }
}

const UNSUPPORTED = new Set(['baidu', 'quark', 'github', 'webdav', 'feijipan']);
const supports = (platform) => !UNSUPPORTED.has(platform);
const ordinary = (value) =>
  /^Mozilla\/5\.0 \(Windows NT 10\.0; Win64; x64\) AppleWebKit\/537\.36 \(KHTML, like Gecko\) Chrome\/(120|124|127|131)\.0\.0\.0 Safari\/537\.36$/.test(
    String(value),
  );
const pooled = (value) => BUILT_IN.some((identity) => identity.value === value);
const identityOf = (value) => BUILT_IN.find((identity) => identity.value === value);

/** 403 且响应是可识别的边缘安全 HTML 页才算被浏览器过滤（对应 browserBlocked）。 */
function browserBlocked(response) {
  if (response.status !== 403) return false;
  const body = String(response.body ?? '')
    .slice(0, 32768)
    .trimStart()
    .toLowerCase();
  return (
    (body.startsWith('<!doctype html') || body.startsWith('<html')) &&
    /cloudflare|\besa\b|access denied|request blocked|browser|浏览器|请求被拦截|访问被拦截/.test(body)
  );
}

class CloudBrowserUa {
  /** @param {DesktopBrowserUaPool} [pool] */
  constructor(pool) {
    this.pool = pool ?? new DesktopBrowserUaPool();
    /** @type {Map<string, string>} 平台|账号 → 选中的 UA */
    this.identities = new Map();
  }

  /**
   * 本次用的 UA：凭据里绑定的优先，否则按平台+账号固定抽一个。
   * @param {string} platform
   * @param {Record<string, any>|null} [credential]
   */
  selected(platform, credential) {
    const saved = String(credential?.browserUserAgent ?? '');
    if (pooled(saved)) return saved;
    const key = `${platform}|${credential?.userId ?? ''}`;
    if (!this.identities.has(key)) this.identities.set(key, this.pool.next().value);
    return this.identities.get(key);
  }

  /** 登录成功时把选中的 UA 绑进凭据（对应 bindCredential）。 */
  bindCredential(platform, credential) {
    return supports(platform) ? { ...credential, browserUserAgent: this.selected(platform, credential) } : credential;
  }

  /**
   * 替换请求头里的普通浏览器 UA。
   * @param {string} platform
   * @param {Record<string, string>} source
   * @param {Record<string, any>|null} [credential]
   */
  headers(platform, source, credential = null) {
    /** @type {Record<string, string>} */
    const out = {};
    for (const [key, value] of Object.entries(source)) {
      out[key] = supports(platform) && key.toLowerCase() === 'user-agent' && ordinary(value) ? this.selected(platform, credential) : value;
    }
    return out;
  }

  /**
   * 发请求：普通浏览器 UA 被拦时换身份重试（最多 3 个身份，仅匿名读请求）。
   * @param {string} platform
   * @param {string} method
   * @param {string} url
   * @param {Record<string, string>} source
   * @param {(address: string, headers: Record<string, string>) => Promise<import('./http').HttpResult>} request
   * @param {{credential?: Record<string, any>|null, read?: boolean}} [options]
   * @returns {Promise<{response: import('./http').HttpResult, userAgent: string|null}>}
   */
  async send(platform, method, url, source, request, { credential = null, read = true } = {}) {
    const entry = Object.entries(source).find(([key]) => key.toLowerCase() === 'user-agent');
    if (!supports(platform) || !entry || !ordinary(entry[1])) {
      return { response: await request(url, source), userAgent: null };
    }
    let userAgent = this.selected(platform, credential);
    const used = new Set([userAgent]);
    for (let attempt = 0; ; attempt++) {
      const identity = identityOf(userAgent);
      const sent = this.headers(platform, source, { browserUserAgent: userAgent });
      let address = url;
      if (platform === 'c139' && identity) {
        // 移动云盘：设备信息头里的浏览器身份随 UA 同步
        const os = userAgent.includes('Windows NT') ? 'windows 10' : userAgent.includes('Macintosh') ? 'mac os' : 'linux';
        for (const key of ['X-Deviceinfo', 'x-yun-client-info']) {
          if (sent[key] !== undefined) {
            sent[key] = sent[key].replace('|chrome|116.0.0.0|', `|${identity.model}|${identity.version}.0.0.0|`).replace('||windows 10||', `||${os}||`);
          }
        }
      }
      if (platform === 'ilanzou' && new URL(url).hostname === 'apis.ilanzou.com' && identity) {
        // 蓝奏优享：devModel / devVersion 随 UA 同步；不重编码已加密的 token 与签名
        address = address.replace(/([?&]devModel=)[^&]*/, `$1${identity.model}`).replace(/([?&]devVersion=)[^&]*/, `$1${identity.version}`);
      }
      const response = await request(address, sent);
      const authenticated =
        credential != null ||
        Object.entries(source).some(([key, value]) => ['cookie', 'authorization'].includes(key.toLowerCase()) && value);
      // 已登录的请求不轮换：JSON 形式的权限/登录失败与空响应不是浏览器过滤的证据
      if (authenticated || !read || !browserBlocked(response) || attempt >= 2 || used.size >= 3) {
        return { response, userAgent };
      }
      userAgent = this.pool.next({ excluding: used }).value;
      used.add(userAgent);
    }
  }
}

module.exports = {
  BUILT_IN,
  DesktopBrowserUaPool,
  DesktopBrowserUaSession,
  CloudBrowserUa,
  supports,
  ordinary,
  pooled,
  browserBlocked,
};
