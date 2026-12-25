'use strict';
// 中国移动云盘驱动（驱动 id 'c139'）。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/c139.dart     C139Protocol / C139Quota / C139Connector（分享/列表/转存/取链/家庭云）
//   lib/domain/auth.dart             c139Cookie / c139Authorization / c139CloudReady / 网页登录目标
//   lib/domain/links.dart            _mobileShareId（分享 ID 识别）
//   lib/data/resource_link_probe.dart _c139（分享有效性检测）
// 无状态化改造（唯一偏差）：Authorization 每次由壳带来的 Cookie 现算（wenxi 亦如此），
// 账号快照随清理记录固化进 args。临时转存目录名按本服务改为 DsPlayer临时转存_（wenxi 为 AsterLink）。
// 未移植（任务书拍板）：9 连汉字 / 符号口令解析（c139_passcode.dart 的 C139Passcode 命令流），
// 含 openShare/_commandPage/_resolveCommandShare 的 linkCode 路线；上传、建分享、删除/移动/重命名
// （临时目录清理所需的 batchTrash 除外）。

const { gunzipSync } = require('node:zlib');
const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jBool, jObj, jList, asJson, ifEmpty, tryInt, newId, sleep } = require('../core/json');
const http = require('../core/http');
const crypto = require('../core/crypto');
const { cookiePairs } = require('../core/credentials');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded } = require('../core/retry');
const links = require('../core/links');
const probe = require('../core/probe');
const { cloudChecksum } = require('../core/token_session');

const KEY = 'PVGDwmcvfs1uV3d1';
const SHARE_BASE = 'https://share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp';
const CLOUD_BASE = 'https://personal-kd-njs.yun.139.com/hcy';
const FAMILY_BASE = 'https://yun.139.com/orchestration/familyCloud-rebuild';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
const SHARE_UA = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Mobile Safari/537.36';
const MOBILE_PAGES = new Set(['shareweb', 'share', 'login', 'register', 'account', 'index', 'download', 'passport', 'help', 'w', 'm', 'i']);
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024; // wenxi c139_passcode.dart maxResponseBytes
const TASK_DELAY_MS = 800;
const TEMP_ROOT = /^DsPlayer临时转存_[0-9a-f-]{36}$/;

const LOGIN_CODES = new Set([
  '401', '403', '1809111401', '200000401', '200000413', '1909011501', '200050432',
  '1010010002', '200000415', '04000005', '01000003', '01000002', '04510001',
]);

class C139Protocol {
  /** Dart Uri.encodeComponent：除 A-Za-z0-9-._~ 外全部百分号编码（与 encodeURIComponent 的差异是 !'()*）。 */
  static encodeComponent(value) {
    return encodeURIComponent(String(value)).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  }

  /** 双层 md5 签名（对应 calculateSign）。 */
  static calculateSign(body, timestamp, random) {
    const chars = C139Protocol.encodeComponent(body).split('').sort();
    const digest = (text) => crypto.md5(Buffer.from(text, 'utf8'));
    return digest(`${digest(Buffer.from(chars.join(''), 'utf8').toString('base64'))}${digest(`${timestamp}:${random}`)}`).toUpperCase();
  }

  /** mcloud-sign 头（对应 signHeader）。 */
  static signHeader(body) {
    const now = new Date();
    const two = (n) => String(n).padStart(2, '0');
    const timestamp = `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())} ${two(now.getHours())}:${two(now.getMinutes())}:${two(now.getSeconds())}`;
    const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const bytes = crypto.random(16);
    let random = '';
    for (const b of bytes) random += alphabet[b % alphabet.length];
    return `${timestamp},${random},${C139Protocol.calculateSign(body, timestamp, random)}`;
  }

  /** 请求体 AES-CBC（key 固定，iv 前置）→ base64（对应 encrypt）。 */
  static encrypt(body, iv = null) {
    const nonce = iv ?? crypto.random(16);
    const cipher = crypto.aesCbc(true, Buffer.from(body, 'utf8'), Buffer.from(KEY, 'utf8'), nonce);
    return Buffer.concat([nonce, cipher]).toString('base64');
  }

  /** 响应解密：base64(iv16+cipher)，可叠加 gzip（对应 decrypt）。 */
  static decrypt(value) {
    try {
      const raw = Buffer.from(String(value).trim(), 'base64');
      requireThat(raw.length > 16, '139 加密响应长度无效');
      let decoded = crypto.aesCbc(false, raw.subarray(16), Buffer.from(KEY, 'utf8'), raw.subarray(0, 16));
      if (decoded.length >= 2 && decoded[0] === 0x1f && decoded[1] === 0x8b) {
        decoded = gunzipSync(decoded);
      }
      return decoded.toString('utf8');
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError('139 响应无法解密');
    }
  }
}

/** 容量解析（对应 C139Quota）。 */
class C139Quota {
  /** @param {unknown} value @returns {number|null} */
  static number(value) {
    const n = typeof value === 'number' ? value : parseFloat(String(value ?? ''));
    return Number.isFinite(n) && n >= 0 && n <= 2 ** 42 ? n : null;
  }

  /** @param {Record<string, any>} data @param {string} nickname */
  static parse(data, nickname) {
    const values = data.diskInfo && typeof data.diskInfo === 'object' && !Array.isArray(data.diskInfo) ? data.diskInfo : data;
    const totalMb = C139Quota.number(values.diskSize);
    requireThat(totalMb !== null && totalMb > 0, '移动云盘未返回有效总容量，请重试');
    const freeMb = C139Quota.number(values.freeDiskSize);
    let usedMb = C139Quota.number(values.usedSize);
    if (freeMb !== null && freeMb <= totalMb) usedMb = totalMb - freeMb;
    if (usedMb === null) {
      const quotas = values.quotaList;
      if (Array.isArray(quotas) && quotas.length) {
        const usages = quotas.map((quota) => (quota && typeof quota === 'object' ? C139Quota.number(quota.usedSize) : null));
        if (usages.every((v) => v !== null)) usedMb = usages.reduce((sum, v) => sum + v, 0);
      }
    }
    requireThat(usedMb !== null, '移动云盘未返回有效已用容量，请重试');
    const mb = 1024 * 1024;
    return { name: nickname, used: Math.round(usedMb * mb), total: Math.round(totalMb * mb) };
  }
}

class C139Driver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.cloudUa = new CloudBrowserUa();
    this.taskDelayMs = TASK_DELAY_MS;
  }

  meta() {
    return {
      id: 'c139',
      label: '中国移动云盘',
      version: '0.1.0',
      // wenxi 两入口均有（auth.dart candidate/normalize 的 c139 分支已移植）
      loginModes: ['web', 'cookie'],
      supportsShare: true,
      // 分享解析与检测游客可用；下载/播放必须登录（转存路线）；口令解析未移植
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/c139.dart',
          'lib/domain/auth.dart',
          'lib/domain/links.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  webLogin() {
    return {
      url: 'https://yun.139.com/w/',
      allowedHosts: ['yun.139.com', 'user-njs.yun.139.com', 'personal-kd-njs.yun.139.com', 'share-kd-njs.yun.139.com', 'caiyun.139.com', 'mail.10086.cn'],
      capture: 'cookie',
      cookieDomains: ['https://yun.139.com', 'https://yun.139.com/w/', 'https://yun.139.com/m/', 'https://user-njs.yun.139.com', 'https://personal-kd-njs.yun.139.com', 'https://share-kd-njs.yun.139.com', 'https://caiyun.139.com', 'https://mail.10086.cn'],
      clearCookieDomains: [],
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      desktopMode: true,
      readyWhen: { type: 'cookie_has', names: ['auth_token', 'ORCHES-I-ACCOUNT-ENCRYPT', 'ud_id'] },
    };
  }

  // ───────── 凭据（wenxi auth.dart 的 c139 分支） ─────────

  /** @param {string} raw @param {string} key */
  static cookieValue(raw, key) {
    let value = '';
    for (const [name, v] of Object.entries(cookiePairs(raw))) {
      if (name.toLowerCase() === key.toLowerCase()) {
        value = v;
        break;
      }
    }
    try {
      value = decodeURIComponent(value);
    } catch {
      return '';
    }
    return /[\x00-\x1f\x7f-\x9f]/.test(value) ? '' : value.trim();
  }

  /** Authorization：显式 cookie 优先，其次 auth_token + 账号密文现算 Basic（对应 c139Authorization）。 */
  static authorizationOf(raw) {
    const explicit = C139Driver.cookieValue(raw, 'authorization');
    if (explicit) return explicit;
    const token = C139Driver.cookieValue(raw, 'auth_token');
    let account = '';
    try {
      account = Buffer.from(C139Driver.cookieValue(raw, 'ORCHES-I-ACCOUNT-ENCRYPT'), 'base64').toString('utf8');
    } catch {
      /* 未完成的登录保持等待 */
    }
    if (!token || !/^\+?\d{6,20}$/.test(account)) return '';
    return `Basic ${Buffer.from(`pc:${account}:${token}`, 'utf8').toString('base64')}`;
  }

  /** @param {Record<string, any>|null} c 对应 C139Connector.authorization。 */
  authorization(c) {
    if (!c) return '';
    const value = ifEmpty(String(c.authorization ?? ''), String(c.secondary ?? ''));
    return value || C139Driver.authorizationOf(String(c.primary ?? ''));
  }

  /** @param {Record<string, any>|null} c */
  requiredAuth(c) {
    const auth = this.authorization(c);
    requireThat(auth, '移动云盘登录未完成，请重新网页登录');
    return auth;
  }

  /** @param {string} auth */
  static accountId(auth) {
    try {
      const decoded = Buffer.from(String(auth).replace('Basic', '').trim(), 'base64').toString('utf8').split(':');
      return decoded[1] ?? '';
    } catch {
      return '';
    }
  }

  plausible(raw) {
    return (
      !!C139Driver.authorizationOf(String(raw ?? '')) ||
      (!!C139Driver.cookieValue(String(raw ?? ''), 'Os_SSo_Sid') && !!C139Driver.cookieValue(String(raw ?? ''), 'RMKEY'))
    );
  }

  normalize(raw) {
    const value = String(raw ?? '').trim().replace(/^Cookie:/i, '').trim();
    requireThat(this.plausible(value), '请在移动云盘首页复制完整 Cookie，需包含云盘 authorization 或 auth_token 与账号信息');
    return value;
  }

  candidate(raw) {
    const value = this.normalize(raw);
    return {
      primary: value,
      authorization: C139Driver.authorizationOf(value),
      userDomainId: C139Driver.cookieValue(value, 'ud_id'),
    };
  }

  // ───────── 协议 ─────────

  _send(method, url, headers, { body, read = false } = {}) {
    return this.cloudUa
      .send(
        'c139',
        method,
        url,
        headers,
        (address, sent) =>
          read ? guarded(() => http.request(method, address, { body, headers: sent })) : http.request(method, address, { body, headers: sent }),
        { credential: null, read: read && (method === 'GET' || method === 'HEAD') },
      )
      .then(({ response }) => response);
  }

  /** @param {string} account */
  common(account) {
    return { account, accountType: 1 };
  }

  /** @param {import('../core/http').HttpResult} response @param {Record<string, any>} j */
  _check(response, j) {
    const code = ifEmpty(jStr(j, 'resultCode'), jStr(j, 'code'));
    if ([401, 403].includes(response.status) || LOGIN_CODES.has(code)) {
      throw new LoginRequired('移动云盘登录已失效，请重新网页登录');
    }
    requireThat(
      response.successful && (!('success' in j) || jBool(j, 'success')) && (!code || ['0', '0000', '200'].includes(code)),
      ifEmpty(ifEmpty(jStr(j, 'desc'), jStr(j, 'message')), `139 请求失败（HTTP ${response.status}）`),
    );
    return j;
  }

  /** @param {Record<string, any>} j 取 data 里可能的响应信封。 */
  static unwrap(j) {
    const d = jObj(j, 'data');
    for (const key of ['getOutLinkInfoResp', 'getOutLinkGeneralResp', 'getOutLinkRes']) {
      const nested = d[key];
      if (nested && typeof nested === 'object' && !Array.isArray(nested)) return nested;
    }
    return d;
  }

  /**
   * 固定头组（对应 cloudHeaders；UA 由 CloudBrowserUa 换池身份，设备信息头随 UA 同步）。
   * @param {string} auth @param {string} body @param {Record<string, any>|null} c
   * @param {{includeCookie?: boolean, includeSkey?: boolean, family?: boolean, familyUserDomain?: boolean}} [options]
   */
  cloudHeaders(auth, body, c, options = {}) {
    const { includeCookie = false, includeSkey = false, family = false, familyUserDomain = false } = options;
    const headers = {
      Authorization: auth,
      'mcloud-sign': C139Protocol.signHeader(body),
      'x-yun-channel-source': '10000034',
      'x-yun-app-channel': '10000034',
      'x-huawei-channelSrc': family ? '10230043' : '10000034',
      'mcloud-version': '7.17.9',
      'mcloud-client': '10701',
      'mcloud-channel': '1000101',
      'mcloud-route': '001',
      'x-yun-module-type': '100',
      'x-yun-api-version': 'v1',
      'x-yun-svc-type': family ? '2' : '1',
      'x-SvcType': family ? '2' : '1',
      ...(family && familyUserDomain ? { 'mcloud-userid-flag': '1' } : {}),
      caller: 'web',
      'x-inner-ntwk': '2',
      'CMS-DEVICE': 'default',
      'x-m4c-src': '10002',
      'x-m4c-caller': 'PC',
      'X-Deviceinfo': '||9|7.17.9|chrome|116.0.0.0|2cdaf7ada9e353c70eba99092e177991||windows 10||zh-CN|||',
      'x-yun-client-info': '||9|7.17.9|chrome|116.0.0.0|2cdaf7ada9e353c70eba99092e177991||windows 10||zh-CN|||dW5kZWZpbmVk||',
      'INNER-HCY-ROUTER-HTTPS': '1',
      'Sec-Fetch-Site': 'same-site',
      'Sec-Fetch-Mode': 'cors',
      'Sec-Fetch-Dest': 'empty',
      'X-Requested-With': 'mark.via',
      'Content-Type': 'application/json;charset=UTF-8',
      'User-Agent': UA,
      Origin: 'https://yun.139.com',
      Referer: 'https://yun.139.com/',
      Accept: 'application/json, text/plain, */*',
    };
    const cookie = String(c?.primary ?? '');
    if (includeCookie && cookie) headers.Cookie = cookie;
    if (includeSkey) {
      const skey = C139Driver.cookieValue(cookie, 'skey');
      requireThat(includeCookie && skey, '139 登录态缺少 skey，请重新获取完整 Cookie');
      headers['mcloud-skey'] = skey;
    }
    return headers;
  }

  /**
   * 个人云接口（明文 JSON + mcloud-sign，对应 cloud）。
   * @param {string} url @param {Record<string, unknown>} body @param {string} auth @param {Record<string, any>|null} c
   * @param {{includeCookie?: boolean, includeSkey?: boolean, family?: boolean, familyUserDomain?: boolean}} [options]
   */
  async _cloud(url, body, auth, c, options = {}) {
    requireThat(auth, '请配置中国移动云盘 Authorization');
    const plain = JSON.stringify(body);
    const readOnly = [`${CLOUD_BASE}/file/getDownloadUrl`, `${CLOUD_BASE}/file/list`, `${CLOUD_BASE}/task/get`].includes(url);
    const response = await this._send('POST', url, this.cloudHeaders(auth, plain, c, options), { body: plain, read: readOnly });
    if ([401, 403].includes(response.status)) this._check(response, {});
    return this._check(response, response.json);
  }

  /**
   * 分享接口（AES 加密请求体 + 可加密响应，对应 share）。
   * @param {string} url @param {string|null} operation @param {Record<string, unknown>} body
   * @param {string|null} auth @param {{anonymous?: boolean}} [options]
   */
  async _share(url, operation, body, auth, { anonymous = false } = {}) {
    const plain = JSON.stringify(operation === null ? body : { [operation]: body });
    const headers = {
      'hcy-cool-flag': '1',
      'Accept-Encoding': 'identity',
      'x-deviceinfo': '||3|12.27.0|||||chrome 150.0.0.0|360X444|zh-cn|||',
      'x-huawei-channelsrc': '10245500',
      'x-mm-source': '0002',
      'Content-Type': 'application/json;charset=UTF-8',
      'User-Agent': SHARE_UA,
      Origin: 'https://yun.139.com',
      Referer: 'https://yun.139.com/',
      Accept: 'application/json, text/plain, */*',
      ...(anonymous ? {} : { 'mcloud-sign': C139Protocol.signHeader(plain) }),
      ...(!anonymous && auth ? { Authorization: auth } : {}),
    };
    const readOnly = [
      `${SHARE_BASE}/IOutLink/getOutLinkGeneral`,
      `${SHARE_BASE}/IOutLink/getOutLinkInfoV6`,
      `${SHARE_BASE}/IBatchOprTask/queryBatchOprTaskDetail`,
    ].includes(url);
    const response = await this._send('POST', url, headers, { body: C139Protocol.encrypt(plain), read: readOnly });
    if (!response.successful) this._check(response, {});
    requireThat(Buffer.byteLength(response.body) <= MAX_RESPONSE_BYTES, '移动分享响应过大');
    let j;
    try {
      j = response.json;
    } catch {
      j = asJson(JSON.parse(C139Protocol.decrypt(response.body)));
    }
    return this._check(response, j);
  }

  // ───────── 账号 ─────────

  async probe({ auth }) {
    return { ok: true, account: await this._account(auth ?? {}), authPatch: {} };
  }

  /** @param {Record<string, any>} c 对应 account。 */
  async _account(c) {
    const auth = this.requiredAuth(c);
    const body = { userDomainId: ifEmpty(C139Driver.cookieValue(String(c.primary ?? ''), 'ud_id'), String(c.userDomainId ?? '')) };
    const read = async (endpoint) => {
      const response = await this._cloud(`https://user-njs.yun.139.com/user/disk/${endpoint}`, body, auth, c, {
        includeCookie: true,
        includeSkey: !!C139Driver.cookieValue(String(c.primary ?? ''), 'skey'),
      });
      return C139Quota.parse(C139Driver.unwrap(response), ifEmpty(ifEmpty(String(c.nickname ?? ''), C139Driver.accountId(auth)), '139 用户'));
    };
    try {
      return await read('quota/detail');
    } catch (e) {
      if (e instanceof LoginRequired) throw e;
      // 当前官网网页端也走这个个人空间端点
      return read('getPersonalDiskInfo');
    }
  }

  // ───────── 分享 ─────────

  /** linkCode 口令参数（未移植的命令分享标识）。 */
  static linkCode(url) {
    try {
      const uri = new URL(String(url ?? ''));
      const value = uri.searchParams.get('linkCode') ?? '';
      return value && value.length <= 128 && !/[\x00-\x1f]/.test(value) ? value : '';
    } catch {
      return '';
    }
  }

  /**
   * 分享 ID 识别（wenxi links.dart 的 _mobileShareId，完整移植）。
   * @param {string} url
   */
  static mobileShareId(url) {
    let cleaned = String(url ?? '').replace(/\s+|%(?:20|0a|0d)/gi, '');
    const comment = cleaned.indexOf('/*');
    if (comment >= 0) cleaned = cleaned.substring(0, comment);
    cleaned = cleaned.replace(/\/+$/, '');
    let uri = null;
    try {
      uri = new URL(cleaned);
    } catch {
      return null;
    }
    const command = uri.searchParams.get('linkCode') ?? '';
    if (command && command.length <= 128 && !/[\x00-\x1f]/.test(command)) return command;
    const parts = links.parts(cleaned);
    const webId = links.pathId(cleaned, '/w/i/([A-Za-z0-9_-]+)');
    if (webId) return webId;
    for (const part of parts) {
      if (!part.pathname.endsWith('/m/i')) continue;
      const mobileId = /^([A-Za-z0-9]+)(?:&|$)/.exec(part.search.replace(/^\?/, ''))?.[1];
      if (mobileId) return mobileId;
    }
    const queryId = links.queryId(cleaned, 'linkID');
    if (queryId) return queryId;
    const shortId = links.pathId(cleaned, '/w/([A-Za-z0-9]+)');
    if (shortId && !MOBILE_PAGES.has(shortId.toLowerCase())) return shortId;
    for (const part of [...parts].reverse()) {
      const last = /\/([A-Za-z0-9]+)$/.exec(part.pathname)?.[1];
      if (last && !MOBILE_PAGES.has(last.toLowerCase())) return last;
    }
    // 兜底只认 8 位以上字母数字，避免把主机名/页面名/密码当 ID
    for (const part of parts) {
      const values = [
        ...part.pathname.split('/'),
        ...[...part.searchParams.entries()]
          .filter(([key]) => !['pwd', 'pass', 'passcode', 'password', 'code', 'accesscode'].includes(key.toLowerCase()))
          .map(([, value]) => value),
      ];
      for (const value of values) {
        if (/^[A-Za-z0-9]{8,}$/.test(value) && !MOBILE_PAGES.has(value.toLowerCase())) return value;
      }
    }
    return null;
  }

  /** @param {string} url */
  shareId(url) {
    let uri = null;
    try {
      uri = new URL(String(url ?? '').replace(/\s+|%(?:20|0a|0d)/gi, ''));
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username) return null;
    const host = uri.hostname.toLowerCase();
    if (host !== 'yun.139.com' && !host.endsWith('.yun.139.com') && host !== 'caiyun.139.com' && !host.endsWith('.caiyun.139.com')) return null;
    return C139Driver.mobileShareId(url);
  }

  /**
   * 打开分享（对应 openShare 的非口令分支）。
   * @param {{url: string, password?: string}} link @param {Record<string, any>|null} c
   */
  async openShare(link, c) {
    if (C139Driver.linkCode(link.url)) {
      throw new AppError('移动口令分享暂不支持解析，请使用分享链接或提取码链接', { code: 'unsupported_share_command' });
    }
    const shareId = this.shareId(link.url);
    requireThat(shareId, '139 分享链接缺少链接 ID');
    const generalResponse = await this._share(`${SHARE_BASE}/IOutLink/getOutLinkGeneral`, 'getOutLinkGeneralReq', { linkID: shareId, isPasswd: 1, account: '' }, null, { anonymous: true });
    const general = jList(C139Driver.unwrap(generalResponse), 'outLinkGeneral')[0] ?? {};
    const auth = c ? this.authorization(c) : '';
    return {
      mode: 'share',
      title: ifEmpty(jStr(general, 'lkName'), '中国移动云盘分享'),
      rootId: 'root',
      metadata: {
        linkId: shareId,
        password: ifEmpty(ifEmpty(link.password ?? '', jStr(general, 'passwd')), jStr(general, 'password')),
        authorization: auth,
        account: C139Driver.accountId(auth),
        cookie: String(c?.primary ?? ''),
      },
      sourceLink: { url: link.url, shareId, passcode: link.password ?? '' },
    };
  }

  /** 缩略图（对应 _thumbnail）。 */
  static thumbnail(item) {
    const urls = jList(item, 'thumbnailUrls');
    const large = urls.filter((v) => jStr(v, 'style').toLowerCase() === 'large').map((v) => jStr(v, 'url')).filter(Boolean);
    const any = urls.map((v) => jStr(v, 'url')).filter(Boolean);
    return large[0] ?? any[0] ?? ifEmpty(ifEmpty(jStr(item, 'bigthumbnailURL'), jStr(item, 'midthumbnailURL')), jStr(item, 'thumbnailURL'));
  }

  /**
   * 列目录（对应 list 的分享/个人分支）。
   * @param {any} share @param {string} parent @param {Record<string, any>|null} c
   */
  async _list(share, parent, c) {
    const files = [];
    const seen = new Set();
    const dir = ifEmpty(String(parent ?? ''), 'root');
    if (share.mode === 'share') {
      for (let begin = 1; begin <= 20000; begin += 200) {
        const d = C139Driver.unwrap(
          await this._share(`${SHARE_BASE}/IOutLink/getOutLinkInfoV6`, 'getOutLinkInfoReq', {
            account: '',
            linkID: share.metadata.linkId,
            passwd: share.metadata.password ?? '',
            caSrt: 1,
            coSrt: 1,
            srtDr: 0,
            bNum: begin,
            pCaID: dir,
            eNum: begin + 199,
          }, null, { anonymous: true }),
        );
        requireThat(Array.isArray(d.caLst) || Array.isArray(d.coLst), '移动云盘分享列表响应不完整，请刷新重试');
        const batch = [
          ...jList(d, 'caLst').map((j) => ({
            id: jStr(j, 'caID'),
            name: jStr(j, 'caName'),
            displayName: null,
            size: 0,
            isDirectory: true,
            parentId: dir,
            token: '',
            modifiedAt: ifEmpty(jStr(j, 'udTime'), jStr(j, 'ctTime')),
            thumbnailUrl: '',
            hashType: null,
            hashValue: null,
          })),
          ...jList(d, 'coLst').map((j) => ({
            id: jStr(j, 'coID'),
            name: jStr(j, 'coName'),
            displayName: null,
            size: jInt(j, 'coSize'),
            isDirectory: jBool(j, 'isdir', jInt(j, 'coType') === 2),
            parentId: dir,
            token: '',
            modifiedAt: ifEmpty(jStr(j, 'udTime'), jStr(j, 'ctTime')),
            thumbnailUrl: C139Driver.thumbnail(j),
            hashType: null,
            hashValue: null,
          })),
        ];
        requireThat(batch.every((f) => f.id), '移动云盘分享文件标识缺失，请刷新列表');
        const fresh = batch.filter((f) => f.id && !seen.has(f.id) && seen.add(f.id));
        files.push(...fresh);
        if (batch.length < 200 || !fresh.length) break;
        requireThat(begin < 19801, '目录文件过多，请缩小范围后重试');
      }
      return files;
    }
    const auth = ifEmpty(c ? this.authorization(c) : '', jStr(share.metadata, 'authorization'));
    let cursor;
    const cursors = new Set();
    for (let page = 0; page < 100; page++) {
      const d = C139Driver.unwrap(
        await this._cloud(`${CLOUD_BASE}/file/list`, {
          pageInfo: { pageSize: 100, pageCursor: cursor ?? null },
          orderBy: 'updated_at',
          orderDirection: 'DESC',
          parentFileId: dir,
          imageThumbnailStyleList: ['Small', 'Large'],
        }, auth, c),
      );
      requireThat(Array.isArray(d.items), '移动云盘文件列表响应不完整，请刷新重试');
      const items = jList(d, 'items');
      requireThat(items.every((item) => jStr(item, 'fileId')), '移动云盘文件标识缺失，请刷新列表');
      files.push(
        ...items
          .filter((j) => !seen.has(jStr(j, 'fileId')) && seen.add(jStr(j, 'fileId')))
          .map((j) => ({
            id: jStr(j, 'fileId'),
            name: jStr(j, 'name'),
            displayName: null,
            size: jInt(j, 'size'),
            isDirectory: jStr(j, 'type') === 'folder' || jBool(j, 'isFolder'),
            parentId: dir,
            token: '',
            modifiedAt: jStr(j, 'updatedAt'),
            thumbnailUrl: C139Driver.thumbnail(j),
            hashType: null,
            hashValue: null,
          })),
      );
      const rawNext = jStr(d, 'nextPageCursor').trim();
      const next = rawNext.toLowerCase() === 'null' ? '' : rawNext;
      if (!next || !items.length || !cursors.add(next)) break;
      cursor = next;
      requireThat(page < 99, '目录文件过多，请缩小范围后重试');
    }
    return files;
  }

  async shareResolve({ url, password = '', auth = null }) {
    const share = await this.openShare({ url, password }, auth);
    const files = await this._list(share, share.rootId, auth);
    return { share, files, authPatch: {} };
  }

  async shareList({ share, parent = '', auth = null }) {
    const files = await this._list(share, ifEmpty(String(parent ?? ''), share.rootId), share.mode === 'share' ? null : auth);
    return { files, authPatch: {} };
  }

  // ───────── 取链 ─────────

  /**
   * 个人盘取链（对应 download 的 personal 分支）。
   * @param {any} file @param {Record<string, any>|null} c @param {Record<string, any>} share
   */
  async _personalDownload(file, c, share = { mode: 'personal', rootId: 'root', metadata: {} }) {
    const auth = ifEmpty(this.authorization(c), jStr(share.metadata, 'authorization'));
    const d = C139Driver.unwrap(await this._cloud(`${CLOUD_BASE}/file/getDownloadUrl`, { fileId: file.id }, auth, c));
    const url = ifEmpty(jStr(d, 'downloadUrl'), jStr(d, 'url'));
    requireThat(url, '139 没有返回可用下载链接');
    let uri = null;
    try {
      uri = new URL(url);
    } catch {
      uri = null;
    }
    requireThat(uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username, '移动云盘返回的下载地址无效');
    return {
      url,
      fileName: file.name,
      expectedSize: file.size,
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
      headers: { 'User-Agent': UA, Referer: 'https://yun.139.com/' },
    };
  }

  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    const spec = share.mode === 'share'
      ? await this._transferDownload(share, file, requireThatShareAuth(auth))
      : await this._personalDownload(file, auth, share);
    return C139Driver.specOut(spec);
  }

  /** 分享转存取链（对应 _transferDownload）。 */
  async _transferDownload(share, file, c) {
    requireThat(jStr(share.metadata, 'linkId'), '此移动口令未返回可转存的分享 ID，请使用原分享链接下载或转存');
    const auth = this.requiredAuth(c);
    const name = `DsPlayer临时转存_${newId()}`;
    const directory = await this._temporaryFolder(name, c);
    const cleanup = { drive: 'c139', args: { folderId: directory, name, auth: { ...c, authorization: auth } } };
    const token = this.stageCleanup(cleanup) ?? null;
    cleanup.token = token ?? undefined;
    try {
      await this.saveShareIn(share, [file], directory, c);
      const transferred = await this._waitCopied(file, directory, c);
      const spec = await this._personalDownload(transferred, c);
      return { ...spec, fileName: file.name, cleanup };
    } catch (e) {
      try {
        await this.runCleanup(cleanup.args);
      } catch {
        /* 已登记的清理会在下一个安全时机重试 */
      }
      throw e;
    }
  }

  /** 建目录（对应 _temporaryFolder）。 */
  async _temporaryFolder(name, c) {
    const auth = this.requiredAuth(c);
    const result = C139Driver.unwrap(
      await this._cloud(`${CLOUD_BASE}/file/create`, {
        parentFileId: 'root',
        name,
        description: '',
        type: 'folder',
        fileRenameMode: 'force_rename',
      }, auth, c),
    );
    const id = jStr(result, 'fileId');
    requireThat(id && id !== 'root', '移动云盘未返回临时目录 ID');
    return id;
  }

  /** 分享转存（对应 saveShare：createOuterLinkBatchOprTask + 轮询）。 */
  async saveShareIn(share, files, target, c) {
    requireThat(share.mode === 'share', '请打开分享链接');
    const auth = this.requiredAuth(c);
    const account = C139Driver.accountId(this.requiredAuth(c));
    requireThat(account, '无法从 139 Authorization 解析账号');
    const request = {
      createOuterLinkBatchOprTaskReq: {
        msisdn: account,
        ownerAccount: '',
        taskType: 1,
        taskInfo: {
          contentInfoList: files.filter((f) => !f.isDirectory).map((f) => `/${f.id}`),
          catalogInfoList: files.filter((f) => f.isDirectory).map((f) => f.id),
          newCatalogID: target,
          linkID: share.metadata.linkId,
          newCatalogName: '文析助手转存',
          needPassword: true,
        },
        linkID: share.metadata.linkId,
        needPassword: true,
      },
      commonAccountInfo: this.common(account),
    };
    const response = await this._share(`${SHARE_BASE}/IBatchOprTask/createOuterLinkBatchOprTask`, null, request, auth);
    // 不同部署的 139 后端信封不同
    const taskId = ifEmpty(jStr(C139Driver.unwrap(response), 'taskID'), jStr(jObj(response, 'data'), 'taskID'));
    requireThat(taskId, '139 转存未返回任务 ID');
    for (let attempt = 0; attempt < 40; attempt++) {
      const result = C139Driver.unwrap(
        await this._share(`${SHARE_BASE}/IBatchOprTask/queryBatchOprTaskDetail`, null, {
          queryBatchOprTaskDetailReq: {
            taskID: taskId,
            msisdn: account,
            commonAccountInfo: this.common(account),
          },
        }, auth),
      );
      const task = jObj(result, 'batchOprTask');
      const status = jStr(task, 'taskStatus').toLowerCase();
      requireThat(!['3', '4', '5', 'failed', 'error'].includes(status), '139 转存任务失败');
      if ((jInt(task, 'taskStatus') === 2 && jInt(task, 'progress') >= 100) || ['succeed', 'success'].includes(status)) {
        const entries = jList(jObj(result, 'contentList'), 'idRspInfo');
        requireThat(entries.every((item) => ['0', '0000'].includes(jStr(item, 'reason'))), '移动云盘部分文件转存失败，请刷新目标目录确认');
        for (const file of files.filter((f) => !f.isDirectory)) {
          requireThat(
            entries.some((entry) => jStr(entry, 'srcId') === file.id && jStr(entry, 'rstId')),
            '移动云盘未确认所选文件的转存结果，请刷新目标目录确认',
          );
        }
        return;
      }
      await sleep(this.taskDelayMs);
    }
    throw new AppError('139 转存任务超时');
  }

  /** 等转存文件可见（对应 OperationStage.waitTransfer 段）。 */
  async _waitCopied(file, directory, c) {
    const personal = { mode: 'personal', rootId: 'root', metadata: {} };
    for (let attempt = 0; attempt < 8; attempt++) {
      const matches = (await this._list(personal, directory, c)).filter(
        (item) => !item.isDirectory && item.name === file.name && (file.size <= 0 || item.size === file.size),
      );
      if (matches.length === 1) {
        const transferred = matches[0];
        requireThat(
          file.hashValue == null || transferred.hashValue == null || file.hashType !== transferred.hashType || file.hashValue.toLowerCase() === transferred.hashValue.toLowerCase(),
          '转存后的文件校验标识不一致',
        );
        return transferred;
      }
      requireThat(matches.length <= 1, '转存目录存在多个同名文件，无法确定下载目标');
      await sleep(this.taskDelayMs);
    }
    throw new AppError('转存已提交，但目标文件暂不可见，请稍后重试');
  }

  /** 异步任务轮询（对应 poll）。 */
  async _poll(id, c) {
    requireThat(id, '移动云盘未返回操作任务 ID，请刷新列表确认');
    const auth = this.requiredAuth(c);
    for (let attempt = 0; attempt < 30; attempt++) {
      const result = C139Driver.unwrap(await this._cloud(`${CLOUD_BASE}/task/get`, { taskId: id }, auth, c));
      requireThat(result.taskInfo && typeof result.taskInfo === 'object' && !Array.isArray(result.taskInfo), '移动云盘未返回有效任务状态');
      const info = jObj(result, 'taskInfo');
      const status = jStr(info, 'status').toLowerCase();
      requireThat(!['failed', 'error', 'cancelled', '3', '4'].includes(status), '139 异步任务失败');
      requireThat(
        jList(result, 'batchFileResults').every((item) => ['', '0', '0000'].includes(jStr(item, 'errCode'))),
        '移动云盘部分文件操作失败，请刷新列表确认',
      );
      if (jInt(info, 'progress') >= 100 || ['success', 'succeed', 'completed', 'done', '2'].includes(status)) return;
      await sleep(this.taskDelayMs);
    }
    throw new AppError('139 异步任务超时');
  }

  // ───────── 临时目录清理 ─────────

  /** 临时目录清理（契约 §六 B 形态；对应 deleteOrAcceptMissing + batchTrash）。 */
  async runCleanup(args) {
    const c = { ...(args.auth ?? {}) };
    requireThat(TEMP_ROOT.test(String(args.name ?? '')), '临时目录标识无效');
    let failed = null;
    try {
      const auth = this.requiredAuth(c);
      const d = C139Driver.unwrap(
        await this._cloud(`${CLOUD_BASE}/recyclebin/batchTrash`, { fileIds: [args.folderId] }, auth, c),
      );
      await this._poll(jStr(d, 'taskId'), c);
      return;
    } catch (e) {
      failed = e;
    }
    const personal = { mode: 'personal', rootId: 'root', metadata: {} };
    const roots = await this._list(personal, 'root', c);
    if (!roots.some((f) => f.id === args.folderId)) return;
    throw failed;
  }

  // ───────── 家庭云（wenxi openFamily/_familyFiles/_familyRequest；经 parent/token 约定暴露） ─────────
  //
  // 服务契约的 personalList 只有扁平 parent 参数，这里用不透明约定承载家庭云：
  //   parent = 'family'                          → 列家庭云空间（虚拟目录）
  //   parent = 'family:<cloudID>'                → 家庭云根目录（现算 rootPath）
  //   parent = 'family:<cloudID>:<catalogID>:<b64(rootPath)>' → 家庭云子目录
  // 家庭云文件项的 token = JSON {family, cloudID, root, path}，personalFileUrl 据此取链。

  /** @param {Record<string, any>} c */
  _familyUserDomain(c) {
    return ifEmpty(C139Driver.cookieValue(String(c?.primary ?? ''), 'ud_id'), String(c?.userDomainId ?? ''));
  }

  /** @param {Record<string, any>} c @param {{useUserDomain?: boolean}} [options] */
  _familyAccount(c, { useUserDomain = false } = {}) {
    const domain = this._familyUserDomain(c);
    if (useUserDomain) return { userDomainId: domain, accountType: 1 };
    const account = C139Driver.accountId(this.requiredAuth(c));
    requireThat(account, '无法读取移动云盘账号，请重新登录');
    return this.common(account);
  }

  /**
   * 家庭云接口（对应 _familyRequest）。
   * @param {string} path @param {Record<string, unknown>} body @param {Record<string, any>} c
   */
  async _familyRequest(path, body, c) {
    const auth = this.requiredAuth(c);
    const useUserDomain =
      ['cloudManage/v1.0/queryFamilyCloud', 'content/v1.2/queryContentList'].includes(path) && !!this._familyUserDomain(c);
    // 网页拦截器先补身份再算 mcloud-sign
    const plain = JSON.stringify({ ...body, commonAccountInfo: this._familyAccount(c, { useUserDomain }) });
    const readOnly = ['content/v1.0/getFileDownLoadURL', 'content/v1.2/queryContentList', 'cloudManage/v1.0/queryFamilyCloud'].includes(path);
    const response = await this._send('POST', `${FAMILY_BASE}/${path}`, this.cloudHeaders(auth, plain, c, {
      includeCookie: true,
      includeSkey: !!C139Driver.cookieValue(String(c?.primary ?? ''), 'skey'),
      family: true,
      familyUserDomain: useUserDomain,
    }), { body: plain, read: readOnly });
    if ([401, 403].includes(response.status)) this._check(response, {});
    const result = response.json;
    this._check(response, result);
    requireThat(result.data && typeof result.data === 'object' && !Array.isArray(result.data), '移动家庭云响应不完整，请重试');
    const value = jObj(result, 'data');
    requireThat(value.result == null || (value.result && typeof value.result === 'object' && !Array.isArray(value.result)), '移动家庭云状态格式无效，请重试');
    if (value.result && typeof value.result === 'object' && !Array.isArray(value.result)) this._check(response, jObj(value, 'result'));
    return value;
  }

  /** 家庭云目录路径校验（对应 _familyPath）。 */
  static familyPath(value) {
    const path = String(value ?? '')
      .trim()
      .replace(/^root:\/*/, 'root:/')
      .replace(/\/+$/, '');
    requireThat(
      path.startsWith('root:/') &&
        path.length > 6 &&
        !/[\x00-\x1f\x7f\\]/.test(path) &&
        path.substring(6).split('/').every((part) => part && part !== '.' && part !== '..'),
      '移动家庭云未返回有效目录路径，请刷新列表',
    );
    return path;
  }

  /**
   * 家庭云文件列表（对应 _familyFiles）。
   * @param {string} cloudID @param {string} rootPath @param {string} parent catalogID（根为 ''）
   * @param {Record<string, any>} c
   */
  async _familyFiles(cloudID, rootPath, parent, c) {
    const files = [];
    const seen = new Set();
    for (let page = 1; page <= 100; page++) {
      const value = await this._familyRequest('content/v1.2/queryContentList', {
        catalogType: 3,
        cloudID,
        cloudType: 1,
        catalogID: parent,
        contentSortType: 0,
        pageInfo: { pageNum: page, pageSize: 100 },
        sortDirection: 1,
      }, c);
      const path = C139Driver.familyPath(jStr(value, 'path'));
      requireThat(parent === '' ? path === rootPath : path.startsWith(`${rootPath}/`) && path.endsWith(`/${parent}`), '移动家庭云目录不一致，请刷新列表');
      const total = tryInt(jStr(value, 'totalCount'));
      requireThat(!('totalCount' in value) || (total !== null && total >= 0), '移动家庭云文件数量无效');
      requireThat(Array.isArray(value.cloudCatalogList) || Array.isArray(value.cloudContentList) || total === 0, '移动家庭云文件列表不完整，请重试');
      let count = 0;
      for (const [key, directory] of [['cloudCatalogList', true], ['cloudContentList', false]]) {
        requireThat(value[key] === undefined || Array.isArray(value[key]), '移动家庭云文件列表格式无效');
        for (const item of jList(value, key)) {
          const id = jStr(item, directory ? 'catalogID' : 'contentID');
          const name = jStr(item, directory ? 'catalogName' : 'contentName');
          const size = directory ? 0 : tryInt(jStr(item, 'contentSize'));
          requireThat(id && name && size !== null && size >= 0, '移动家庭云文件信息不完整，请刷新列表');
          requireThat(!seen.has(id), '移动家庭云返回重复分页，请刷新列表');
          seen.add(id);
          files.push({
            id: directory ? `family:${cloudID}:${id}:${Buffer.from(rootPath, 'utf8').toString('base64url')}` : id,
            name,
            displayName: null,
            size,
            isDirectory: directory,
            parentId: parent,
            token: directory ? '' : JSON.stringify({ family: true, cloudID, root: rootPath, path }),
            modifiedAt: ifEmpty(jStr(item, 'lastUpdateTime'), jStr(item, 'createTime')),
            thumbnailUrl: directory ? '' : C139Driver.thumbnail(item),
            hashType: null,
            hashValue: null,
          });
          count++;
        }
      }
      requireThat(files.length <= 10000 && (total === null || files.length <= total), '移动家庭云文件数量不一致或过多，请进入子目录后重试');
      if ((total !== null && files.length === total) || (total === null && count < 100)) return files;
      requireThat(count > 0, '移动家庭云文件列表不完整，请刷新重试');
    }
    throw new AppError('移动家庭云目录分页过多，请进入子目录后重试');
  }

  /** @param {string} parent */
  static parseFamilyParent(parent) {
    // family:<cloudID>[:<catalogID>:<b64root>]
    const match = /^family:([A-Za-z0-9_-]+)(?::([^:]*):([A-Za-z0-9_-]+))?$/.exec(String(parent ?? ''));
    if (!match) return null;
    const rootPath = match[3] ? Buffer.from(match[3], 'base64url').toString('utf8') : '';
    if (match[3] && (!rootPath || !rootPath.startsWith('root:/'))) return null;
    return { cloudID: match[1], catalogID: match[2] ?? '', rootPath };
  }

  /**
   * 个人盘列目录（含家庭云虚拟层）。
   * @param {{parent?: string, auth: Record<string, any>|null}} args
   */
  async personalList({ parent = 'root', auth }) {
    if (!auth) throw new LoginRequired('请先登录移动云盘'); // wenxi c139.dart:832
    const p = String(parent ?? 'root');
    if (p === 'family') {
      const spaces = await this.familySpaces(auth);
      return {
        files: spaces.map((space) => ({
          id: `family:${space.id}`,
          name: space.name,
          displayName: null,
          size: 0,
          isDirectory: true,
          parentId: 'family',
          token: '',
          modifiedAt: '',
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        })),
        authPatch: {},
      };
    }
    if (p.startsWith('family:')) {
      const parsed = C139Driver.parseFamilyParent(p);
      requireThat(parsed, '移动家庭云信息已缺失，请重新选择家庭');
      const c = auth;
      let rootPath = parsed.rootPath;
      if (!rootPath) {
        // 根目录：先用单页查询解析 rootPath（对应 openFamily）
        const value = await this._familyRequest('content/v1.2/queryContentList', {
          catalogType: 3,
          cloudID: parsed.cloudID,
          cloudType: 1,
          catalogID: '',
          contentSortType: 0,
          pageInfo: { pageNum: 1, pageSize: 1 },
          sortDirection: 1,
        }, c);
        rootPath = C139Driver.familyPath(jStr(value, 'path'));
      }
      const files = await this._familyFiles(parsed.cloudID, rootPath, parsed.catalogID, c);
      return { files, authPatch: {} };
    }
    return { files: await this._list({ mode: 'personal', rootId: 'root', metadata: {} }, ifEmpty(p, 'root'), auth), authPatch: {} };
  }

  /** 家庭云空间列表（对应 familySpaces）。 */
  async familySpaces(credential) {
    const spaces = [];
    const seen = new Set();
    for (let page = 1; page <= 20; page++) {
      const value = await this._familyRequest('cloudManage/v1.0/queryFamilyCloud', {
        pageInfo: { pageNum: page, pageSize: 100 },
      }, credential);
      const total = tryInt(jStr(value, 'totalCount'));
      requireThat(!('totalCount' in value) || (total !== null && total >= 0), '移动家庭云数量无效');
      requireThat(
        (Array.isArray(value.familyCloudList) && value.familyCloudList.every((item) => item && typeof item === 'object')) || (value.familyCloudList === undefined && total === 0),
        '移动未返回家庭云列表，请重试',
      );
      const batch = jList(value, 'familyCloudList');
      for (const item of batch) {
        const id = jStr(item, 'cloudID');
        requireThat(/^[A-Za-z0-9_-]+$/.test(id) && !seen.has(id), '移动家庭云列表重复或编号无效，请刷新重试');
        seen.add(id);
        spaces.push({ id, name: ifEmpty(jStr(item, 'cloudName'), '家庭云') });
      }
      requireThat(total === null || spaces.length <= total, '移动家庭云数量不一致，请重试');
      if ((total !== null && spaces.length === total) || (total === null && batch.length < 100)) return spaces;
      requireThat(batch.length > 0, '移动家庭云列表不完整，请重试');
    }
    throw new AppError('移动家庭云数量过多，请在官网整理后重试');
  }

  /** @param {{file: any, auth: Record<string, any>|null, forPlayback?: boolean}} args */
  async personalFileUrl({ file, auth, forPlayback = false }) {
    if (!auth) throw new LoginRequired('请先登录移动云盘'); // wenxi c139.dart:1248
    let family = null;
    try {
      const parsed = JSON.parse(String(file.token ?? ''));
      if (parsed && typeof parsed === 'object' && parsed.family) family = parsed;
    } catch {
      family = null;
    }
    if (family) {
      const path = C139Driver.familyPath(family.path);
      const rootPath = C139Driver.familyPath(family.root);
      // 对应 _checkFamilyPath：根层文件比对根路径，子层以 /<catalogID> 结尾
      requireThat(
        file.parentId ? path.startsWith(`${rootPath}/`) && path.endsWith(`/${file.parentId}`) : path === rootPath,
        '移动家庭云目录不一致，请刷新列表',
      );
      const d = await this._familyRequest('content/v1.0/getFileDownLoadURL', {
        catalogType: 3,
        cloudID: family.cloudID,
        cloudType: 1,
        contentID: file.id,
        path,
      }, auth);
      const url = ifEmpty(jStr(d, 'downloadURL'), jStr(d, 'url'));
      requireThat(url, '139 没有返回可用下载链接');
      let uri = null;
      try {
        uri = new URL(url);
      } catch {
        uri = null;
      }
      requireThat(uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username, '移动云盘返回的下载地址无效');
      return {
        url,
        headers: { 'User-Agent': UA, Referer: 'https://yun.139.com/' },
        fileName: file.name ?? null,
        expectedSize: file.size ?? null,
        checksumType: file.hashType ?? null,
        checksumValue: file.hashValue ?? null,
        guestDownload: false,
        expiresAt: null,
        cleanupToken: null,
        authPatch: {},
      };
    }
    return this.shareFileUrl({ share: { mode: 'personal', rootId: 'root', metadata: {} }, file, auth, forPlayback });
  }

  // ───────── 登录 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    if (mode !== 'web') throw new AppError(`中国移动云盘仅支持网页登录：${mode}`, { code: 'bad_mode' });
    return { kind: 'web', message: '请在网页中登录中国移动云盘', web: this.webLogin() };
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (data.mode !== 'web') throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    const raw = String(input?.webResult?.cookies ?? '');
    if (!raw.trim()) return { kind: 'web', message: '请在网页中登录中国移动云盘', web: this.webLogin() };
    const fields = this.candidate(raw);
    if (!fields.authorization) {
      throw new AppError('移动云盘登录尚未完成，请在网页进入网盘首页后重新保存');
    }
    let account = { name: '139 用户' };
    try {
      account = await this._account(fields);
    } catch (e) {
      if (e instanceof LoginRequired) throw e;
      // 校验失败时按 Cookie 推断昵称（对应 LoginCredentials.c139Account）
      const cookie = fields.primary;
      const nickname = ifEmpty(
        ifEmpty(
          ifEmpty(C139Driver.cookieValue(cookie, 'ORCHES-I-ACCOUNT-SIMPLIFY'), decodeBase64Utf8(C139Driver.cookieValue(cookie, 'ORCHES-I-ACCOUNT-ENCRYPT'))),
          C139Driver.cookieValue(cookie, 'Login_UserNumber'),
        ),
        C139Driver.accountId(fields.authorization),
      );
      account = { name: ifEmpty(nickname, '139 用户') };
    }
    return { kind: 'done', credentials: this.cloudUa.bindCredential('c139', fields), account };
  }

  // ───────── 分享有效性检测（对应 _c139，匿名） ─────────

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    const shareId = this.shareId(item.url);
    if (C139Driver.linkCode(item.url)) return probe.STATE.UNSUPPORTED;
    return probe.withBudget(async (http0) => {
      const response = await http0.request(
        `${SHARE_BASE}/IOutLink/getOutLinkInfoV6`,
        {
          body: C139Protocol.encrypt(JSON.stringify({
            getOutLinkInfoReq: {
              account: '',
              linkID: shareId,
              passwd: item.password ?? '',
              caSrt: 1,
              coSrt: 1,
              srtDr: 0,
              bNum: 1,
              pCaID: 'root',
              eNum: 1,
            },
          })),
          contentType: 'application/json; charset=utf-8',
          headers: {
            'hcy-cool-flag': '1',
            'x-deviceinfo': '||3|12.27.0|||||chrome 150.0.0.0|360X444|zh-cn|||',
            'x-huawei-channelsrc': '10245500',
            'x-mm-source': '0002',
            Origin: 'https://yun.139.com',
            Referer: 'https://yun.139.com/',
          },
        },
      );
      let value;
      try {
        value = response.json;
      } catch {
        value = asJson(JSON.parse(C139Protocol.decrypt(response.body)));
      }
      const error = probe.error(value, {
        field: 'resultCode' in value ? 'resultCode' : 'code',
        success: new Set(['', '0', '0000', '200']),
      });
      if (error) return error;
      if (!response.successful) return probe.STATE.UNKNOWN;
      let data = jObj(value, 'data');
      for (const key of ['getOutLinkInfoResp', 'getOutLinkRes']) {
        if (data[key] && typeof data[key] === 'object' && !Array.isArray(data[key])) {
          data = jObj(data, key);
          break;
        }
      }
      if (!Array.isArray(data.caLst) && !Array.isArray(data.coLst)) return probe.STATE.UNKNOWN;
      return probe.files([...(Array.isArray(data.caLst) ? data.caLst : []), ...(Array.isArray(data.coLst) ? data.coLst : [])], new Set(['caID', 'coID']));
    });
  }
}

/** @param {string} raw */
function decodeBase64Utf8(raw) {
  try {
    return Buffer.from(String(raw ?? ''), 'base64').toString('utf8');
  } catch {
    return '';
  }
}

/** @param {Record<string, any>|null} auth */
function requireThatShareAuth(auth) {
  requireThat(auth, '分享下载需要先登录网盘账号');
  return auth;
}

/** DownloadSpec → 对外取链结果（直链无显式有效期：取链即用，失败重取）。 */
C139Driver.specOut = (spec) => ({
  url: spec.url,
  headers: spec.headers,
  fileName: spec.fileName ?? null,
  expectedSize: spec.expectedSize ?? null,
  checksumType: spec.checksumType ?? null,
  checksumValue: spec.checksumValue ?? null,
  guestDownload: false,
  expiresAt: null,
  cleanupToken: spec.cleanup?.token ?? null,
  authPatch: {}, // Authorization 每次由 Cookie 现算，无凭据轮换
});

module.exports = { C139Driver, C139Protocol, C139Quota, mobileShareId: C139Driver.mobileShareId };
