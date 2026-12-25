'use strict';
// 夸克 / UC 共用协议基类。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/quark_uc.dart        QuarkUcConnector
//   lib/data/providers/cookie_cloud.dart    CookieCloudConnector + _CookieCloudHttp
//   lib/data/providers/quark_playback.dart  QuarkPlaybackSource（仅夸克）
//   lib/data/resource_link_probe.dart       _quarkUc（分享有效性检测）
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore / owner 版本比对，替换为
// 「壳每次请求带 auth，响应回 authPatch，由壳写回 Hive」；请求地址、头、判据、
// 重试、Cookie 刷新节奏、错误文案全部原样保留。Zone → AsyncLocalStorage。
// 未移植：夸克移动端转存路线（依赖 Android 真机环境通道，wenxi 自身在非 Android 也停用）。

const { AsyncLocalStorage } = require('node:async_hooks');
const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, tryInt, jBool, jObj, objects, ifEmpty, query, newId, sleep } = require('../core/json');
const http = require('../core/http');
const { cookiePairs, CONTROL } = require('../core/credentials');
const { unescapeDisplayName } = require('../core/html');
const probe = require('../core/probe');
const { guarded } = require('../core/retry');

/** 临时转存根目录名（wenxi 为「文析助手临时转存」，此处按本服务改名，行为一致）。 */
const TEMP_ROOT = 'DsPlayer临时转存';
const VIDEO_EXTS = new Set(['mp4', 'mkv', 'avi', 'mov', 'flv', 'ts', 'm3u8', 'm4v', 'webm', 'wmv']);

class QuarkUcCapacityExceeded extends AppError {
  constructor(
    message = '网盘空间不足，请清理网盘空间后重试',
  ) {
    super(message, { code: 'capacity' });
    this.name = 'QuarkUcCapacityExceeded';
  }
}
class UcOriginalContentMismatch extends AppError {
  constructor() {
    super('UC 返回的内容与所选文件不一致，可能受到外部播放或会员限制', {
      code: 'content_mismatch',
    });
    this.name = 'UcOriginalContentMismatch';
  }
}
class ShareDirectUnavailable extends AppError {
  constructor(message) {
    super(message, { code: 'share_direct_unavailable' });
    this.name = 'ShareDirectUnavailable';
  }
}
class QuarkPlaybackResponseError extends AppError {
  constructor(message) {
    super(message, { code: 'playback_source' });
    this.name = 'QuarkPlaybackResponseError';
  }
}
// wenxi 2.6.0 把 _QuarkPlaybackResponseError 改名公有 QuarkFastTransferUnavailable
// （语义不变：快传链路不可用/响应无效 → 下载路线回退转存），驱动沿用原名。

/** 快传下载通道的两个专用 UA（wenxi quark_playback.dart 2.6.0）。 */
const DOWNLOAD_API_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/3.23.1 Chrome/112.0.5615.165 Electron/24.1.3 Safari/537.36 AppVersion/3.23.1';
const DOWNLOAD_UA = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36';

/** UC 端点返回过裸 / 带引号 / 带标签的摘要；只放行明确的 32 位十六进制或 24 字符 Base64。 */
function fileMd5(value) {
  const raw = String(value ?? '').trim();
  if (!raw || ['0', 'null', 'none', 'undefined'].includes(raw.toLowerCase())) return '';
  const match = /(?:^|[^0-9a-f])([0-9a-f]{32})(?:[^0-9a-f]|$)/i.exec(raw);
  if (match) return match[1].toLowerCase();
  if (/^[A-Za-z0-9+/]{22}={0,2}$/.test(raw)) {
    const bytes = Buffer.from(raw, 'base64');
    if (bytes.length === 16) return bytes.toString('hex');
  }
  return '';
}
function noMd5(value) {
  const raw = String(value ?? '').trim().toLowerCase();
  return !raw || ['0', 'null', 'none', 'undefined', '-', 'n/a', 'na'].includes(raw);
}
const isVideo = (name) => VIDEO_EXTS.has(String(name).split('.').pop().toLowerCase());
const isNetwork = (e) => e && (e.code === 'network' || e.code === 'timeout' || e.code === 'transient');

/** 两家协议常量（UA 取自 quark.dart / uc.dart 的 webUa / cloudUa 与 cookie_cloud.dart 的分享 UA）。 */
const PLATFORMS = {
  quark: {
    key: 'quark',
    label: '夸克网盘',
    shortName: '夸克',
    domain: 'quark.cn',
    base: 'https://drive-pc.quark.cn',
    origin: 'https://pan.quark.cn',
    product: 'ucpro',
    webUa:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.0.8.649',
    apiUa:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.12-a038f7b798 Safari/537.36 Channel/pckk_other_ch',
    shareUa:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.9.7.761 QuarkCloudDrivePC/6.9.7.761 quark-cloud-drive/2.5.40',
    refreshField: 'quarkSessionRefreshedAt',
    config: 'https://drive-pc.quark.cn/1/clouddrive/config?pr=ucpro&fr=pc',
  },
  uc: {
    key: 'uc',
    label: 'UC 网盘',
    shortName: 'UC',
    domain: 'uc.cn',
    base: 'https://pc-api.uc.cn',
    origin: 'https://drive.uc.cn',
    product: 'UCBrowser',
    webUa:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    apiUa:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) uc-cloud-drive/1.6.1 Chrome/100.0.4896.160 Electron/18.3.5.16-b62cf9c50d Safari/537.36 Channel/ucpan_other_ch',
    shareUa:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) uc-cloud-drive/1.8.8 Chrome/100.0.4896.160 Electron/18.3.5.16-b62cf9c50d Safari/537.36 Channel/ucpan_other_ch',
    refreshField: 'ucSessionRefreshedAt',
    config: 'https://pc-api.uc.cn/1/clouddrive/config?pr=UCBrowser&fr=pc',
  },
};

const REFRESH_INTERVAL_MS = 90 * 60 * 1000;

class QuarkUcDriver {
  /**
   * @param {keyof typeof PLATFORMS} key
   * @param {{now?: () => number, stageCleanup?: (cleanup: any) => string|void, runCleanup?: (cleanup: any) => Promise<void>}} [deps]
   */
  constructor(key, deps = {}) {
    this.p = PLATFORMS[key];
    this.quark = key === 'quark';
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.taskDelayMs = 750;
    this.zone = new AsyncLocalStorage();
    /** 用户设置：是否允许免转存直链（wenxi directShareDownloadEnabled），null = 两者都允许。 */
    this.directShareDownloadEnabled = null;
    this.gateTail = Promise.resolve();
  }

  /** 串行闸（对应 AsyncGate）：上一次失败不挡住下一次。 @template T @param {() => Promise<T>} action */
  gate(action) {
    const result = this.gateTail.then(action);
    this.gateTail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  get short() {
    return this.p.shortName;
  }

  // ───────── 凭据 ─────────

  plausible(raw) {
    const cookie = String(raw ?? '');
    if (!cookie.trim() || CONTROL.test(cookie)) return false;
    const p = cookiePairs(cookie);
    return '__pus' in p && '__puus' in p;
  }

  normalize(raw) {
    const value = String(raw ?? '')
      .trim()
      .replace(/^Cookie:/i, '')
      .trim();
    requireThat(this.plausible(value), 'Cookie 需同时包含非空的 __pus 和 __puus');
    return value;
  }

  candidate(raw) {
    return { primary: this.normalize(raw) };
  }

  /**
   * 建立本次操作的会话（对应 _CookieCloudHttp.run）。嵌套调用复用当前会话；
   * isolated=true 时另起一个隔离会话（游客 / 账号两条路线互不污染）。
   * @template T
   * @param {Record<string, any>|null} auth
   * @param {string} fallback
   * @param {(session: CookieSession) => Promise<T>|T} action
   * @param {{isolated?: boolean}} [options]
   */
  run(auth, fallback, action, { isolated = false } = {}) {
    const nested = isolated ? undefined : this.zone.getStore();
    if (nested) return action(nested);
    const raw = auth?.primary ?? fallback ?? '';
    const cookie = String(raw)
      .trim()
      .replace(/^Cookie:/i, '')
      .trim();
    if (auth && !this.plausible(cookie)) {
      throw new LoginRequired(`${this.short} 登录信息不完整，请重新网页登录`);
    }
    requireThat(!CONTROL.test(cookie), `${this.short} Cookie 格式无效`);
    const refreshedAt = tryInt(auth?.[this.p.refreshField]) ?? 0;
    const session = {
      cookie,
      initialCookie: cookie,
      refreshedAt,
      initialRefreshedAt: refreshedAt,
      refreshAttempted: false,
    };
    return this.zone.run(session, () => action(session));
  }

  /** 本次操作里被服务端刷新过的凭据（壳原样写回）。 @param {CookieSession} session */
  authPatch(session) {
    const patch = {};
    if (session.cookie !== session.initialCookie) patch.primary = session.cookie;
    if (session.refreshedAt !== session.initialRefreshedAt) {
      patch[this.p.refreshField] = String(session.refreshedAt);
    }
    return patch;
  }

  /** @param {import('../core/http').HttpResult} response */
  loginRequired(response) {
    if (response.status === 401) return true;
    try {
      const json = response.json;
      return jInt(json, 'status') === 401 || jInt(json, 'code') === 31001;
    } catch {
      return false;
    }
  }

  /** @param {import('../core/http').HttpResult} response */
  cookieUpdates(response) {
    /** @type {Record<string, string>} */
    const updates = {};
    for (const header of response.setCookies()) {
      const pair = header.split(';')[0].trim();
      const eq = pair.indexOf('=');
      if (eq <= 0 || eq >= pair.length - 1) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (['__pus', '__puus', '__pugs'].includes(name) && value && !CONTROL.test(value)) {
        updates[name] = value;
      }
    }
    return updates;
  }

  /** 吸收响应里刷新的 __pus / __puus / __pugs（对应 _accept）。 */
  async accept(session, response) {
    if (!response.successful || this.loginRequired(response)) return false;
    const updates = this.cookieUpdates(response);
    if (!Object.keys(updates).length) return false;
    const pairs = cookiePairs(session.cookie);
    Object.assign(pairs, updates);
    session.cookie = Object.entries(pairs)
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
    if ('__puus' in updates) session.refreshedAt = this.now();
    return '__puus' in updates;
  }

  /** 主动续会话：去掉 __puus 只带 __pus 请求 config（对应 _refreshSession）。 */
  async refreshSession(session) {
    if (session.refreshAttempted) return false;
    session.refreshAttempted = true;
    const pairs = cookiePairs(session.cookie);
    delete pairs.__puus;
    if (!('__pus' in pairs)) return false;
    try {
      const result = await http.get(this.p.config, {
        Cookie: Object.entries(pairs)
          .map(([k, v]) => `${k}=${v}`)
          .join('; '),
        'User-Agent': this.quark ? this.p.apiUa : this.p.webUa,
        Origin: this.p.origin,
        Referer: `${this.p.origin}/`,
      });
      return await this.accept(session, result);
    } catch {
      // 一次临时刷新失败后，现有会话可能仍可用
      return false;
    }
  }

  /** @param {CookieSession} session */
  async ensureFresh(session) {
    const stamp = session.refreshedAt;
    const time = this.now();
    if (stamp > 0 && time >= stamp && time - stamp < REFRESH_INTERVAL_MS) return;
    await this.refreshSession(session);
  }

  // ───────── 请求 ─────────

  headers(cookie, { transfer = false } = {}) {
    const origin = transfer ? 'https://fast.uc.cn' : this.p.origin;
    // 会话内服务端已刷新的 Cookie 优先（对应 CookieCloudConnector.headers 的 current?.cookie ?? cookie）
    const current = this.zone.getStore();
    return {
      Cookie: current ? current.cookie : cookie,
      'User-Agent': this.quark ? this.p.apiUa : this.p.webUa,
      Origin: origin,
      Referer: `${origin}/`,
    };
  }

  url(path, extra = {}) {
    const values = { pr: this.p.product, fr: 'pc' };
    if (path === 'file/sort') values._fetch_sub_dirs = 0;
    if (this.quark && path === 'file/sort') {
      Object.assign(values, { uc_param_str: '', fetch_all_file: 1, fetch_risk_file_name: 1 });
    }
    if (this.quark && path === 'share/sharepage/detail') {
      Object.assign(values, {
        force: 0,
        _fetch_banner: 0,
        _fetch_share: 0,
        fetch_relate_conversation: 0,
      });
    }
    if (
      this.quark &&
      ['file/delete', 'file/rename', 'file/move', 'share', 'share/password'].includes(path)
    ) {
      values.uc_param_str = '';
    }
    return query(`${this.p.base}/1/clouddrive/${path}`, { ...values, ...extra });
  }

  /**
   * 带会话的请求（对应 _CookieCloudHttp.request）：注入 Cookie 与 UA，吸收刷新，
   * 登录失效时刷新一次重试。read=true 的 POST 走读请求重试预算。
   * @param {CookieSession} session
   * @param {string} method
   * @param {string} url
   * @param {{body?: any, headers?: Record<string, string>, contentType?: string, followRedirects?: boolean, read?: boolean}} [options]
   */
  async rawRequest(session, method, url, options = {}) {
    const uri = new URL(url);
    const passthrough = () =>
      http.request(method, url, {
        body: options.body,
        headers: options.headers,
        contentType: options.contentType,
        followRedirects: options.followRedirects ?? true,
      });
    // 移动端签名自带鉴权；非本家域名不注入网页 Cookie（原注释语义保留）
    if (
      (this.quark && uri.hostname === 'drive-m.quark.cn') ||
      (uri.hostname !== this.p.domain && !uri.hostname.endsWith(`.${this.p.domain}`))
    ) {
      return passthrough();
    }
    const cloud =
      this.quark ||
      uri.pathname.endsWith('/member') ||
      uri.pathname.endsWith('/file/sort') ||
      (uri.pathname.endsWith('/file/download') && !uri.searchParams.has('entry'));
    const send = () =>
      http.request(method, url, {
        body: options.body,
        contentType: options.contentType,
        followRedirects: options.followRedirects ?? true,
        headers: {
          ...options.headers,
          Cookie: session.cookie,
          'User-Agent': cloud ? this.p.apiUa : this.p.webUa,
        },
      });
    for (let attempt = 0; attempt < 2; attempt++) {
      const sentCookie = session.cookie;
      const result = await (method === 'GET' || options.read ? guarded(send) : send());
      await this.accept(session, result);
      if (attempt === 0 && this.loginRequired(result)) {
        if (session.cookie !== sentCookie || (await this.refreshSession(session))) continue;
      }
      return result;
    }
    throw new LoginRequired(`${this.short} 登录已失效，请重新网页登录`);
  }

  providerError(message, fallback, code = undefined) {
    if (code === 32003 || /^capacity\s+limit\b/i.test(String(message).trim())) {
      return new QuarkUcCapacityExceeded();
    }
    return new AppError(ifEmpty(message, fallback));
  }

  /** @param {import('../core/http').HttpResult} result */
  success(result) {
    if (this.loginRequired(result)) {
      throw new LoginRequired(`${this.short} 登录已失效，请重新网页登录`);
    }
    // 解析失败原样抛出（对应 result.json 的「服务响应不是有效 JSON」，不被 providerError 覆盖）
    const json = result.json;
    const status = parseInt(jStr(json, 'status'), 10);
    const code = parseInt(jStr(json, 'code'), 10);
    if (
      !result.successful ||
      !(status === 200 || (Number.isNaN(status) && code === 0)) ||
      ('code' in json && code !== 0)
    ) {
      throw this.providerError(
        jStr(json, 'message'),
        `${this.short} 请求失败（HTTP ${result.status}）`,
        Number.isNaN(code) ? undefined : code,
      );
    }
    requireThat(json.data && typeof json.data === 'object', `${this.short} 响应缺少有效数据，请重试`);
    return Array.isArray(json.data) ? { data: json.data } : json.data;
  }

  async post(session, path, body, cookie, extra = {}, { read = false } = {}) {
    const result = await this.rawRequest(session, 'POST', this.url(path, extra), {
      body: JSON.stringify(body),
      contentType: 'application/json; charset=utf-8',
      headers: this.headers(cookie),
      read,
    });
    return this.success(result);
  }

  async get(session, url, cookie, { transfer = false } = {}) {
    return this.success(
      await this.rawRequest(session, 'GET', url, { headers: this.headers(cookie, { transfer }) }),
    );
  }

  // ───────── 账号 ─────────

  /** 校验并返回账号信息（对应 CookieCloudConnector.authenticate / _account）。 */
  async _account(session, credential) {
    const data = await this.get(session, this.url('member', { fetch_subscribe: true, _ch: 'home' }), credential.primary);
    const used = tryInt(jStr(data, 'use_capacity'));
    const total = tryInt(jStr(data, 'total_capacity'));
    requireThat(used !== null && used >= 0 && total !== null && total > 0, `${this.short} 未返回有效容量，请重试`);
    let nickname = ifEmpty(ifEmpty(jStr(data, 'nickname'), jStr(data, 'username')), jStr(credential, 'nickname'));
    if (!nickname) {
      try {
        const result = await http.get(`${this.p.origin}/account/info`, this.headers(credential.primary));
        const json = result.successful ? result.json : {};
        if (jBool(json, 'success')) nickname = jStr(jObj(json, 'data'), 'nickname');
      } catch (e) {
        // 云盘容量接口已证明登录有效；网页昵称获取失败不作数（wenxi 只吞 AppException）
        if (!(e instanceof AppError)) throw e;
      }
    }
    return { name: ifEmpty(nickname, `${this.short} 用户`), used, total };
  }

  authenticate(credential) {
    return this.run(credential, '', async (session) => {
      let account;
      try {
        account = await this._account(session, credential);
      } catch (e) {
        // 对应 wenxi：AccountLoginRequired 直接上抛；其余 AppException 降级为无名账号
        if (e instanceof LoginRequired) throw e;
        if (!(e instanceof AppError)) throw e;
        account = { name: ifEmpty(jStr(credential, 'nickname'), `${this.short} 用户`) };
      }
      return {
        credentials: {
          ...credential,
          primary: session.cookie,
          ...(session.refreshedAt > 0 ? { [this.p.refreshField]: String(session.refreshedAt) } : {}),
        },
        account,
      };
    });
  }

  account(credential) {
    return this.run(credential, '', (session) => this._account(session, credential));
  }

  // ───────── 分享 ─────────

  /** @param {string} url */
  shareId(url) {
    try {
      const uri = new URL(url);
      if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
      const host = uri.hostname.toLowerCase();
      if (host !== this.p.domain && !host.endsWith(`.${this.p.domain}`)) return null;
    } catch {
      return null;
    }
    return require('../core/links').pathId(url, '/s/([A-Za-z0-9]+)');
  }

  /**
   * @param {CookieSession} session
   * @param {{url: string, shareId: string, passcode?: string}} link
   * @param {Record<string, any>|null} credential
   */
  async openShareIn(session, link, credential) {
    requireThat(link.shareId, '分享链接缺少分享 ID');
    const cookie = credential?.primary ?? '';
    const data = await this.post(
      session,
      'share/sharepage/token',
      {
        pwd_id: link.shareId,
        passcode: link.passcode ?? '',
        ...(this.quark ? { support_visit_limit_private_share: true } : { share_for_transfer: true }),
      },
      cookie,
    );
    const share = {
      mode: 'share',
      title: ifEmpty(jStr(data, 'title'), `${this.short}分享`),
      rootId: ifEmpty(jStr(data, 'first_fid'), this.quark ? '' : '0'),
      metadata: { shareId: link.shareId, stoken: jStr(data, 'stoken'), cookie, passcode: link.passcode ?? '' },
      sourceLink: link,
    };
    requireThat(share.metadata.stoken, `${this.short} 未返回分享凭证，请重新解析`);
    return share;
  }

  openShare(link, credential) {
    return this.run(credential, '', (session) => this.openShareIn(session, link, credential));
  }

  /**
   * 列目录（逐页拉全，对应 QuarkUcConnector.list + CookieCloudConnector.list）。
   * @param {any} share BrowseSession 形态对象
   * @param {string} parentId
   * @param {Record<string, any>|null} credential
   */
  async list(share, parentId, credential) {
    return this.run(credential, share.metadata.cookie, async () => {
      if (share.mode === 'personal' && credential == null) {
        throw new LoginRequired(`请先登录 ${this.short} 网盘`);
      }
      return this.listIn(share, ifEmpty(parentId, '0'), credential);
    });
  }

  async listIn(share, parentId, credential) {
    const cookie = credential?.primary || share.metadata.cookie || '';
    const isShare = share.mode === 'share';
    const pageSize = this.quark ? 100 : 50;
    const result = [];
    const seen = new Set();
    for (let page = 1; page <= 100; page++) {
      const path = isShare ? (this.quark ? 'share/sharepage/detail' : 'transfer_share/detail') : 'file/sort';
      const extra = {
        ...(isShare ? { pwd_id: share.metadata.shareId, stoken: share.metadata.stoken } : {}),
        pdir_fid: parentId,
        ...(isShare && this.quark ? { ver: 2 } : {}),
        ...(isShare && !this.quark
          ? { entry: 'ft', fetch_file_list: 1, passcode: '', _fetch_task: 1, _fetch_share: 1 }
          : {}),
        _page: page,
        _size: pageSize,
        _fetch_total: 1,
        _sort: isShare ? (this.quark ? 'file_type:asc,file_name:asc' : '') : 'file_type:asc,updated_at:desc',
      };
      const data = await this.get(this.zone.getStore(), this.url(path, extra), cookie, {
        transfer: isShare && !this.quark,
      });
      const rawBatch = data.list ?? jObj(jObj(data, 'detail_info'), 'list');
      requireThat(Array.isArray(rawBatch), `${this.short}文件列表响应不完整，请刷新重试`);
      const batch = objects(rawBatch);
      let added = 0;
      for (const j of batch) {
        requireThat(jStr(j, 'fid'), `${this.short}文件标识缺失，请刷新列表`);
        if (seen.has(jStr(j, 'fid'))) continue;
        seen.add(jStr(j, 'fid'));
        added++;
        const checksum = this.quark ? '' : fileMd5(jStr(j, 'md5'));
        const name = ifEmpty(jStr(j, 'file_name'), jStr(j, 'fname'));
        result.push({
          id: jStr(j, 'fid'),
          name,
          displayName: this.quark ? unescapeDisplayName(name) : null,
          size: jInt(j, 'size', jInt(j, 'fsize')),
          isDirectory: jBool(j, 'dir', jInt(j, 'dir') === 1 || jInt(j, 'isdir') === 1),
          // 分享根目录可能与分享者物理目录不同
          parentId: isShare ? parentId : ifEmpty(jStr(j, 'pdir_fid'), parentId),
          token: jStr(j, isShare ? 'share_fid_token' : 'fid_token'),
          modifiedAt: ifEmpty(jStr(j, 'updated_at'), jStr(j, 'modify_time')),
          thumbnailUrl: jStr(j, 'thumbnail'),
          hashType: checksum ? 'md5' : null,
          hashValue: checksum || null,
        });
      }
      if (batch.length < pageSize || added === 0) break;
      requireThat(page < 100, '目录文件过多，请缩小范围后重试');
    }
    return result;
  }

  async poll(session, taskId, cookie) {
    for (let attempt = 0; attempt < 20; attempt++) {
      const data = await this.get(session, this.url('task', { task_id: taskId, retry_index: 0 }), cookie);
      if ([3, 4].includes(jInt(data, 'status')) || [3, 4].includes(jInt(data, 'task_status'))) {
        throw this.providerError(jStr(data, 'message'), `${this.short}异步任务失败`, jInt(data, 'code') || undefined);
      }
      if (jInt(data, 'finished_at') > 0 || jInt(data, 'status') === 2 || jInt(data, 'task_status') === 2) {
        return data;
      }
      await sleep(this.taskDelayMs);
    }
    throw new AppError(`${this.short}异步任务超时`);
  }

  async folder(session, parent, name, cookie) {
    const data = await this.post(
      session,
      'file',
      { pdir_fid: parent, file_name: name, dir_path: '', dir_init_lock: false },
      cookie,
    );
    requireThat(jStr(data, 'fid'), `${this.short}创建目录失败`);
    return jStr(data, 'fid');
  }

  /** 显式转存与临时下载/播放转存共用（对应 saveSharedFiles 的网页路线）。 */
  async saveSharedFiles(session, share, files, target, cookie) {
    requireThat(files.length, '请选择要转存的文件');
    requireThat(
      share.metadata.shareId && share.metadata.stoken && files.every((f) => f.id && f.token),
      `${this.short}分享凭证缺失，请重新打开分享列表`,
    );
    const data = await this.post(
      session,
      'share/sharepage/save',
      {
        pwd_id: share.metadata.shareId,
        stoken: share.metadata.stoken,
        pdir_fid: files[0]?.parentId ?? '',
        to_pdir_fid: target,
        fid_list: files.map((f) => f.id),
        fid_token_list: files.map((f) => f.token),
        scene: 'link',
      },
      cookie,
    );
    requireThat(jStr(data, 'task_id'), `${this.short}转存未返回任务 ID`);
    const task = await this.poll(session, jStr(data, 'task_id'), cookie);
    return (jObj(task, 'save_as').save_as_top_fids ?? [])
      .map((e) => String(e))
      .filter((e) => e);
  }

  // ───────── 取链 ─────────

  /**
   * @param {any} share @param {any} file @param {Record<string, any>|null} credential
   * @param {{forPlayback?: boolean, resolveStream?: ((fid: string) => Promise<any>)|null}} [options]
   */
  async prepareFile(session, share, file, credential, { forPlayback = false, resolveStream = null } = {}) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    const cookie = credential?.primary || share.metadata.cookie || '';
    /** @type {any} */
    let cleanup = null;
    try {
      let fid = file.id;
      if (share.mode === 'share') {
        requireThat(credential != null, `${this.short}分享下载需要登录账号`);
        const root = { mode: 'personal', rootId: '0', metadata: { cookie } };
        // 临时根目录的查找与创建串行，避免并发转存重复建目录；随机名子目录在闸外
        const baseId = await this.gate(async () => {
          const items = await this.listIn(root, '0', credential);
          const existing = items.find((f) => f.isDirectory && f.name === TEMP_ROOT);
          return existing?.id ?? (await this.folder(session, '0', TEMP_ROOT, cookie));
        });
        const directory = await this.folder(session, baseId, `tr_${this.now()}_${newId().slice(0, 8)}`, cookie);
        const staged = {
          url: this.url('file/delete', { uc_param_str: '' }),
          body: JSON.stringify({ action_type: 2, filelist: [directory], exclude_fids: [] }),
          headers: this.headers(cookie),
        };
        staged.token = this.stageCleanup(staged) ?? undefined;
        cleanup = staged;
        const ids = await this.saveSharedFiles(session, share, [file], directory, cookie);
        requireThat(ids.length, `${this.short}转存完成但未返回新文件 ID`);
        requireThat(
          !(forPlayback || resolveStream) || ids.length === 1,
          `${this.short}单文件转存结果不明确，请重新打开分享列表`,
        );
        fid = ids[0];
      }
      if (resolveStream) {
        const stream = await resolveStream(fid);
        return { ...stream, cleanup };
      }
      const data = await this.resolveFile(session, fid, file.name, cookie, { forPlayback });
      const items = Array.isArray(data.data)
        ? objects(data.data)
        : [data.data && typeof data.data === 'object' ? data.data : data];
      const matches = items.filter((item) => jStr(item, 'fid') === fid);
      requireThat(
        matches.length === 1 || (matches.length === 0 && items.length === 1 && !jStr(items[0], 'fid')),
        `${this.short} 返回的下载文件与所选文件不一致，请刷新列表后重试`,
      );
      const item = matches.length ? matches[0] : items[0];
      const direct = ifEmpty(jStr(item, 'download_url'), jStr(item, 'url'));
      requireThat(direct, `${this.short}没有返回可用下载链接`);
      // 夸克下载接口的 md5 与整文件字节对不上（实测），不把它当整文件摘要
      const rawMd5 = item.md5;
      const checksum = this.quark ? '' : fileMd5(rawMd5);
      requireThat(this.quark || noMd5(rawMd5) || checksum, `${this.short} 返回的文件校验值无效，请重试`);
      requireThat(
        String(file.hashType ?? '').toLowerCase() !== 'md5' ||
          !file.hashValue ||
          !checksum ||
          file.hashValue.toLowerCase() === checksum,
        `${this.short} 返回的文件校验值与所选文件不一致，请刷新列表后重试`,
      );
      return {
        url: direct,
        fileName: this.quark ? unescapeDisplayName(ifEmpty(jStr(item, 'file_name'), file.name)) : ifEmpty(jStr(item, 'file_name'), file.name),
        expectedSize: jInt(item, 'size', file.size),
        checksumType: checksum ? 'md5' : (file.hashType ?? null),
        checksumValue: checksum || (file.hashValue ?? null),
        // wenxi 2.6.0：快传下载直链换专用下载 UA（resolvedDownloadHeaders）
        headers: this.resolvedDownloadHeaders(item, cookie),
        cleanup,
      };
    } catch (e) {
      const pending = cleanup;
      if (pending) {
        try {
          await this.runCleanup(pending);
        } catch {
          /* 已登记的清理会在下一个安全时机重试 */
        }
      }
      throw e;
    }
  }

  async resolveFile(session, fid, name, cookie, { forPlayback = false } = {}) {
    if (forPlayback && this.quark) {
      return quarkPlaybackResolve(fid, name, this.headers(cookie));
    }
    // wenxi 2.6.0 quark.dart resolveFile 覆写：账号下载默认走快传通道（绕开转存），
    // 快传不可用/网络失败才回退转存下载；UC 不走快传。
    if (!forPlayback && this.quark) {
      try {
        return await quarkPlaybackResolveDownload(fid, name, this.headers(cookie));
      } catch (e) {
        // 登录失效/账号变化必须透出（wenxi AccountLoginRequired rethrow）；
        // 快传不可用与网络失败回退，其它异常（判据类）照抛
        if (e instanceof LoginRequired) throw e;
        if (!(e instanceof QuarkPlaybackResponseError) && !(e && (e.code === 'network' || e.code === 'timeout'))) throw e;
        return this.post(session, 'file/download', { fids: [fid] }, cookie, { sys: 'win32', ve: '3.23.2' }, { read: true });
      }
    }
    return this.post(session, 'file/download', { fids: [fid] }, cookie, { sys: 'win32', ve: this.quark ? '3.23.2' : '1.6.1' }, { read: true });
  }

  /** wenxi 2.6.0 resolvedDownloadHeaders：快传下载直链换专用下载 UA。 */
  resolvedDownloadHeaders(item, cookie) {
    return {
      ...this.headers(cookie),
      ...(item?._asterlinkFastDownload === true ? { 'User-Agent': DOWNLOAD_UA } : {}),
    };
  }

  /** 免转存分享直链（对应 _shareDownload）。 */
  async shareDownload(session, share, file) {
    const clientHeaders = {
      'User-Agent': this.p.shareUa,
      ...(this.quark
        ? {}
        : { 'Sec-Ch-Ua': '"Not=A?Brand";v="99", "Chromium";v="100", "Google Chrome";v="100"' }),
    };
    const response = await guarded(() =>
      http.postJson(
        this.url('file/download', { sys: 'win32', ve: this.quark ? '6.9.7.761' : '1.8.8' }),
        {
          fids: [file.id],
          fids_token: [file.token],
          pwd_id: share.metadata.shareId,
          stoken: share.metadata.stoken,
          ...(this.quark ? { speedup_session: '', token: '' } : {}),
        },
        { ...this.headers(session.cookie), ...clientHeaders },
      ),
    );
    await this.accept(session, response);
    if ([404, 405].includes(response.status)) {
      throw new ShareDirectUnavailable(`下载接口返回 HTTP ${response.status}`);
    }
    if (!this.quark && [408, 429, 500, 502, 503, 504].includes(response.status)) {
      throw new AppError(
        `UC 游客下载暂不可用（HTTP ${response.status}），请稍后重试或登录账号下载`,
        { code: 'network', retryable: true },
      );
    }
    if ([401, 403].includes(response.status)) return null;
    let json;
    try {
      json = response.json;
    } catch {
      throw new ShareDirectUnavailable('下载接口响应格式异常');
    }
    if ([14001, 41020].includes(jInt(json, 'code'))) {
      throw new ShareDirectUnavailable('分享下载凭证已失效');
    }
    if ([23018, 31001].includes(jInt(json, 'code'))) return null;
    const checked = this.success(response);
    if (!Array.isArray(checked.data) || objects(checked.data).length === 0) {
      throw new ShareDirectUnavailable('下载接口未返回直链数据');
    }
    const data = objects(checked.data);
    requireThat(
      data.length === 1 && jStr(data[0], 'fid') === file.id,
      `${this.short} 返回的下载文件与所选文件不一致，请刷新列表后重试`,
    );
    const item = data[0];
    const address = jStr(item, 'download_url');
    let uri = null;
    try {
      uri = new URL(address);
    } catch {
      uri = null;
    }
    requireThat(
      uri && ['http:', 'https:'].includes(uri.protocol) && !uri.username && !uri.password && uri.hostname.endsWith(`.${this.p.domain}`),
      `${this.short} 未返回有效的分享下载地址`,
    );
    requireThat(file.size <= 0 || jInt(item, 'size') === file.size, `${this.short} 返回的文件大小与所选文件不一致`);
    const downloadHeaders = { ...clientHeaders, Cookie: session.cookie, Referer: `${this.p.origin}/` };
    const pre = await guarded(() =>
      http.peek(address, { ...downloadHeaders, 'Accept-Encoding': 'identity' }, { maxBytes: 1, followRedirects: false }),
    );
    if ([401, 403, 412].includes(pre.status)) return null;
    const range = /^bytes 0-0\/(\d+)$/.exec(pre.header('content-range'));
    const contentLength = parseInt(pre.header('content-length'), 10);
    const total =
      pre.status === 206 && range
        ? parseInt(range[1], 10)
        : pre.status === 200
          ? contentLength
          : NaN;
    const encoding = pre.header('content-encoding').toLowerCase();
    requireThat(
      pre.successful &&
        !Number.isNaN(total) &&
        total > 0 &&
        (!encoding || encoding === 'identity') &&
        (pre.status !== 206 || Number.isNaN(contentLength) || contentLength === 1),
      `${this.short} 分享文件长度检查失败，请稍后重试`,
    );
    if ((file.size > 0 && total !== file.size) || (jInt(item, 'size') > 0 && total !== jInt(item, 'size'))) {
      if (!this.quark) throw new UcOriginalContentMismatch();
      throw new AppError('夸克返回的文件内容与所选文件不一致');
    }
    return {
      url: address,
      fileName: file.displayName,
      expectedSize: total,
      headers: downloadHeaders,
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
    };
  }

  /**
   * 分享直链尝试（对应 tryShareDownload / _tryShareDownload）。
   * @param {any} share @param {any} file @param {Record<string, any>|null} credential
   * @param {{guestEnabled?: boolean, accountEnabled?: boolean, reason?: string|null}} [options]
   */
  async tryShareDownload(
    share,
    file,
    credential,
    { reason = null, guestEnabled: guestOpt, accountEnabled: accOpt } = {},
  ) {
    if (share.mode !== 'share') return null;
    const enabled = this.directShareDownloadEnabled;
    // 未选账号时恒走游客；选了账号后游客/账号两条路线各有独立开关
    const guestEnabled = guestOpt ?? (credential == null || (enabled ? enabled(false) : true));
    const accountEnabled = accOpt ?? (credential != null && (enabled ? enabled(true) : true));
    if (!guestEnabled && !accountEnabled) return null;
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    let current = share;
    let currentFile = file;
    let refreshed = false;
    const refreshTokens = async (account) => {
      const link = current.sourceLink;
      requireThat(link, '原分享链接已缺失，请重新解析');
      const fresh = await this.run(account, '', (s) => this.openShareIn(s, link, account), { isolated: true });
      const parent =
        currentFile.parentId === current.rootId || !currentFile.parentId ? fresh.rootId : currentFile.parentId;
      const files = await this.run(account, '', (s) => this.listIn(fresh, parent, account), { isolated: true });
      const matches = files.filter((c) => c.id === currentFile.id && !c.isDirectory);
      requireThat(matches.length === 1, '原文件已不在分享目录中，请重新解析');
      const freshFile = matches[0];
      requireThat(currentFile.size <= 0 || freshFile.size === currentFile.size, '分享文件大小已变化，请重新解析');
      requireThat(
        !currentFile.hashValue || !freshFile.hashValue || currentFile.hashValue === freshFile.hashValue,
        '分享文件内容已变化，请重新解析',
      );
      current = fresh;
      currentFile = freshFile;
      refreshed = true;
    };
    const attempt = (account) =>
      this.run(account, '', async (s) => {
        if (account != null) await this.ensureFresh(s);
        if (!current.metadata.stoken || !currentFile.token) {
          throw new ShareDirectUnavailable('分享下载凭证缺失');
        }
        return this.shareDownload(s, current, currentFile);
      }, { isolated: true });
    const recover = async (account) => {
      try {
        return await attempt(account);
      } catch (e) {
        if (!(e instanceof ShareDirectUnavailable)) throw e;
        if (refreshed) throw e;
        await refreshTokens(account);
        return attempt(account);
      }
    };

    let guestFailure = null;
    let guest = null;
    if (guestEnabled) {
      try {
        guest = await recover(null);
      } catch (e) {
        if (e instanceof ShareDirectUnavailable) guestFailure = e.message;
        else if (e instanceof LoginRequired) {
          if (!this.quark || credential == null) throw e;
          // 游客分享凭证续期可能要求登录，而所选账号仍有效：继续走账号路线
          guestFailure = '游客分享接口要求登录';
        } else if (e instanceof UcOriginalContentMismatch) guestFailure = '游客接口未返回所选原文件';
        else if (isNetwork(e)) {
          if (this.quark || credential == null) throw e;
          guestFailure = '游客接口连接暂不可用';
        } else throw e;
      }
    }
    if (guest) return { ...guest, guestDownload: true };
    if (credential == null) {
      if (guestFailure) {
        throw new LoginRequired(
          `${this.short}游客下载暂不可用，${refreshed ? '已刷新分享凭证重试；' : ''}请登录后重试（${guestFailure}）`,
        );
      }
      throw new LoginRequired(
        // wenxi 2.6.0 cookie_cloud.dart:389-392 文案
        this.quark
          ? '夸克游客不支持该文件下载，请登录夸克网盘并重新解析分享链接再下载'
          : `${this.short} 此文件不支持游客下载，请登录${this.short}网盘并重新解析分享链接再下载`,
      );
    }
    if (!accountEnabled) return null;
    try {
      return await recover(credential);
    } catch (e) {
      if (!(e instanceof ShareDirectUnavailable)) throw e;
      if (this.quark && reason !== 'cloud_capacity_limit') {
        // 可选直链端点消失或拒绝刷新后的凭证，不能拖垮正常的账号转存路线
        return null;
      }
      throw new AppError(`${this.short}分享直链接口暂不可用：${e.message}；请稍后重试`);
    }
  }

  /**
   * 取链准备（对应 _prepare）。分享：默认转存后取链，空间不足回退免转存直链。
   * @param {any} share @param {any} file @param {Record<string, any>|null} credential
   * @param {{forPlayback?: boolean}} [options]
   */
  async prepare(share, file, credential, { forPlayback = true } = {}) {
    return this.run(credential, share.metadata.cookie, async (session) => {
      // wenxi _prepare 恒用下载文案（播放/下载同一条路径）
      requireThat(!file.isDirectory, '文件夹不能直接下载');
      if (share.mode === 'personal' && credential == null) {
        throw new LoginRequired(`请先登录 ${this.short} 网盘`);
      }
      if (share.mode === 'share') {
        requireThat(share.metadata.stoken && file.token, `${this.short} 分享下载凭证已缺失，请重新打开分享列表`);
      }
      // wenxi cookie_cloud.dart:644 _prepare 无条件 ensureFresh（播放与下载两路
      // 都先续期）——快传取址走裸请求无 401 刷新兜底，Cookie 老化必须在这里续
      await this.ensureFresh(session);
      let spec;
      try {
        spec = await this.prepareFile(session, share, file, credential, { forPlayback });
      } catch (e) {
        if (!(e instanceof QuarkUcCapacityExceeded)) throw e;
        if (!this.quark || share.mode !== 'share' || credential == null) throw e;
        // 转存可能已续期账号 Cookie：本次操作沿用当前会话
        const account = {
          ...credential,
          primary: session.cookie,
          [this.p.refreshField]: String(session.refreshedAt),
        };
        const direct = await this.tryShareDownload(share, file, account, {
          reason: 'cloud_capacity_limit',
          guestEnabled: false,
          accountEnabled: true,
        });
        if (!direct) {
          throw new QuarkUcCapacityExceeded(
            `夸克网盘空间不足，已自动尝试免转存${forPlayback ? '播放' : '下载'}但未成功，请清理网盘空间后重试`,
          );
        }
        return direct;
      }
      let uri = null;
      try {
        uri = new URL(spec.url);
      } catch {
        uri = null;
      }
      requireThat(
        uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username && !uri.password,
        `${this.short} 未返回有效下载地址`,
      );
      requireThat(
        file.size <= 0 || spec.expectedSize <= 0 || file.size === spec.expectedSize,
        `${this.short} 返回的文件大小与所选文件不一致，请刷新列表后重试`,
      );
      let expectedSize = spec.expectedSize > 0 ? spec.expectedSize : file.size;
      // UC 可能返回一个内容为会员提示、自身 md5 自洽的 MP4：先比长度，绝不接受替换对象
      if (
        !this.quark &&
        (isVideo(file.name) || (spec.checksumType === 'md5' && /^[0-9a-f]{32}$/.test(spec.checksumValue ?? '')))
      ) {
        const pre = await guarded(() =>
          http.peek(spec.url, { ...this.headers(session.cookie), 'Accept-Encoding': 'identity' }, { maxBytes: 1 }),
        );
        requireThat(pre.successful, `UC 文件长度检查失败（HTTP ${pre.status}），请重试`);
        const encoding = pre.header('content-encoding').toLowerCase();
        const range = /^bytes 0-0\/(\d+)$/.exec(pre.header('content-range'));
        const contentLength = parseInt(pre.header('content-length'), 10);
        const total =
          pre.status === 206 && range && (Number.isNaN(contentLength) || contentLength === 1)
            ? parseInt(range[1], 10)
            : pre.status === 200
              ? contentLength
              : NaN;
        requireThat(
          (!encoding || encoding === 'identity') && !Number.isNaN(total) && total > 0,
          'UC 未返回可验证的文件长度，请稍后重试',
        );
        if (expectedSize > 0 && expectedSize !== total) throw new UcOriginalContentMismatch();
        expectedSize = total;
      }
      // wenxi _prepare 原样透传 spec（含 headers）——快传下载直链的专用 UA
      // 由 prepareFile 的 resolvedDownloadHeaders 决定，这里重建会把它盖掉
      return { ...spec, expectedSize };
    });
  }

  /** 下载路线：先试免转存直链，不可用再转存（对应 CookieCloudConnector.download）。 */
  async download(share, file, credential) {
    const direct = await this.tryShareDownload(share, file, credential);
    return direct ?? this.prepare(share, file, credential, { forPlayback: false });
  }

  // ───────── 分享有效性检测（对应 _quarkUc，匿名） ─────────

  /** @param {{url: string, password?: string}} item @param {probe.ProbeHttp} http0 */
  async checkIn(http0, item) {
    const quark = this.quark;
    const headers = { Origin: this.p.origin, Referer: `${this.p.origin}/` };
    const shareId = this.shareId(item.url);
    if (!shareId) return probe.STATE.UNSUPPORTED;
    const shareError = (value) => {
      if ('status' in value && jInt(value, 'status') !== 200) {
        return probe.failure(String(jStr(value, 'code')), probe.message(value), { locked: new Set(['41008']) });
      }
      return probe.error(value, { locked: new Set(['41008']) });
    };
    const url = (path, values = {}) => query(`${this.p.base}/1/clouddrive/${path}`, { pr: this.p.product, fr: 'pc', ...values });
    const token = await http0.json(url('share/sharepage/token'), {
      body: {
        pwd_id: shareId,
        passcode: item.password ?? '',
        ...(quark ? { support_visit_limit_private_share: true } : { share_for_transfer: true }),
      },
      headers,
    });
    const tokenError = shareError(token);
    if (tokenError) return tokenError;
    const stoken = jStr(jObj(token, 'data'), 'stoken');
    if (!stoken) return probe.STATE.UNKNOWN;
    const detail = await http0.json(
      url(quark ? 'share/sharepage/detail' : 'transfer_share/detail', {
        pwd_id: shareId,
        stoken,
        pdir_fid: quark ? '' : '0',
        _page: 1,
        _size: 1,
        ...(quark ? { ver: 2 } : { entry: 'ft', fetch_file_list: 1, _fetch_share: 1 }),
      }),
      { headers },
    );
    const detailError = shareError(detail);
    if (detailError) return detailError;
    const data = jObj(detail, 'data');
    if (probe.flag(data.is_expire) || jInt(jObj(data, 'share'), 'status') > 1) return probe.STATE.INVALID;
    return probe.files(data.list);
  }
}

/**
 * 夸克快传播放取址（对应 QuarkPlaybackSource.resolve，授权流程来自 MoePal 4.3.0 的调用点，
 * 只复用协议字段）。
 * @param {string} fid @param {string} name @param {Record<string, string>} headers
 */
async function quarkPlaybackResolve(fid, name, headers) {
  requireThat(identifier(fid), '夸克播放文件标识缺失，请刷新文件列表');
  const message = await playbackSend(fid, name, PC_CONVERSATION, headers);
  let token;
  try {
    token = await playbackToken(message.conversation, message.id, headers);
  } catch (e) {
    // 只有被拒/缺失令牌才换 PC 目标重试一次；取消、登出、换账号错误必须透出
    if (!(e instanceof QuarkPlaybackResponseError) || message.conversation === PC_CONVERSATION) throw e;
    token = await playbackToken(PC_CONVERSATION, message.id, headers, 2);
  }
  return playbackPost('file_download', '播放取址', DOWNLOAD_ENDPOINT, { fids: [fid], speedup_session: '', token }, (data) => playbackDownloadItem(data, fid), headers);
}

/** 快传发消息（wenxi 2.6.0 的 _send：batch_send 抽出，播放走 PC 会话、下载走自有会话）。 */
function playbackSend(fid, name, conversation, headers) {
  const localId = () => `${Date.now()}${String(require('node:crypto').randomInt(1000000)).padStart(6, '0')}`;
  return playbackPost('batch_send', '快传准备', `${SOCIAL_API}/msg/batch_send${SOCIAL_QUERY}`, {
    conversations: [
      {
        merge_file: 0,
        conversation_id: conversation,
        conversation_type: 3,
        file_list: [{ fid, content: name, client_extra: { group_id: localId(), device_model: 'Administrator', local_msg_id: localId() } }],
      },
    ],
    return_msg_as_list: 1,
  }, (data) => playbackMessage(data, fid, conversation), headers);
}

/**
 * 夸克快传下载取址（wenxi 2.6.0 quark_playback.dart resolveDownload）：走登录账号
 * 自己的会话——复用已有文件消息再发新消息，绝不猜收件人；下载 body 无 speedup_session，
 * 直链必须落在 *.drive.quark.cn 的 https 上并标记快传下载（外层据此换下载 UA）。
 * @param {string} fid @param {string} name @param {Record<string, string>} headers
 */
async function quarkPlaybackResolveDownload(fid, name, headers) {
  requireThat(identifier(fid), '夸克下载文件标识缺失，请刷新文件列表');
  // 1. 自有快传会话（唯一，绝不猜收件人）
  const conversation = await playbackPost('conversation_list', '快传会话', `${SOCIAL_API}/list${SOCIAL_QUERY}`, {
    order_field: 'msg_pos',
    order: 'desc',
    size: 50,
    fetch_own_conversation: 1,
    fetch_user_count: 1,
  }, (data) => {
    const rows = playbackObject(data).conversations;
    const own = (Array.isArray(rows) ? rows : []).map(playbackObject).filter(
      (item) => `${item.conv_type ?? item.conversation_type ?? ''}` === '3',
    );
    if (own.length !== 1) throw new QuarkPlaybackResponseError('夸克快传会话尚未就绪');
    const id = ifEmpty(identifier(own[0].conversation_id), identifier(own[0].id));
    if (!id) throw new QuarkPlaybackResponseError('夸克快传会话标识缺失');
    return id;
  }, headers, 1, true);
  // 2. 复用该会话里已有的同 fid 消息（避免重复发送）
  const existing = await playbackPost('message_list', '快传文件记录', `${SOCIAL_API}/msg/list${SOCIAL_QUERY}`, {
    conversation_id: conversation,
    conversation_type: 3,
    size: 50,
    order: 'desc',
  }, (data) => {
    const rows = playbackObject(data).msgs;
    if (!Array.isArray(rows)) throw new QuarkPlaybackResponseError('夸克快传文件记录格式无效');
    for (const raw of rows) {
      const item = playbackObject(raw);
      const file = playbackObject(playbackObject(playbackObject(item.extra).custom_extra).file);
      if (
        `${item.conversation_type ?? ''}` === '3' &&
        identifier(item.conversation_id) === conversation &&
        identifier(file.fid) === fid &&
        identifier(item.store_msg_id)
      ) {
        return identifier(item.store_msg_id);
      }
    }
    return '';
  }, headers, 1, true);
  const message = existing ? { id: existing, conversation } : await playbackSend(fid, name, conversation, headers);
  if (message.conversation !== conversation) throw new QuarkPlaybackResponseError('夸克快传返回了其他会话');
  const token = await playbackToken(conversation, message.id, headers, 1, true);
  return playbackPost('file_download', '下载取址', DOWNLOAD_ENDPOINT, { fids: [fid], token }, (data) => {
    const item = playbackDownloadItem(data, fid);
    const uri = new URL(item.download_url);
    // wenxi：直链必须 https://*.drive.quark.cn:443 且 size>0，否则按快传不可用回退。
    // JS 的 URL.port 对 https 默认端口返回 ''（Dart Uri 推断为 443），两者都视为 443
    const size = tryInt(jStr(item, 'size'));
    const port = uri.port === '' ? '443' : uri.port;
    if (uri.protocol !== 'https:' || !uri.hostname.endsWith('.drive.quark.cn') || port !== '443' || !(size !== null && size > 0)) {
      throw new QuarkPlaybackResponseError('夸克快传下载地址或文件大小无效');
    }
    return { ...item, _asterlinkFastDownload: true };
  }, headers, 1, true);
}

const PC_CONVERSATION = '3000008641494773';
const SOCIAL_API = 'https://drive-social-api.quark.cn/1/clouddrive/chat/conv';
const SOCIAL_QUERY = '?pr=ucpro&fr=pc&sys=win32&ve=3.19.0';
const DOWNLOAD_ENDPOINT = 'https://drive-pc.quark.cn/1/clouddrive/file/download?pr=ucpro&fr=pc&sys=win32&ve=3.23.2';

async function playbackToken(conversation, message, headers, attempt = 1, forDownload = false) {
  return playbackPost(
    'acquire_dl_token',
    '快传授权',
    `https://drive-social-api.quark.cn/1/clouddrive/chat/conv/file/acquire_dl_token?pr=ucpro&fr=pc&sys=win32&ve=3.19.0`,
    { conversation_id: conversation, conversation_type: 3, msg_id: message },
    (data) => {
      const token = playbackObject(data).token;
      if (
        typeof token !== 'string' ||
        !token ||
        token.length > 32768 ||
        token.toLowerCase() === 'null' ||
        /\s|[\x00-\x1f\x7f]/.test(token)
      ) {
        throw new QuarkPlaybackResponseError('夸克快传授权未返回有效令牌，请稍后重试');
      }
      return token;
    },
    headers,
    attempt,
    forDownload,
  );
}

/**
 * @template T
 * @param {string} stage @param {string} label @param {string} endpoint @param {any} body
 * @param {(data: any) => T} parse @param {Record<string, string>} headers @param {number} [attempt]
 * @param {boolean} [forDownload] 快传下载通道：API 请求换 Electron 专用 UA
 *   （wenxi 2.6.0 quark_playback.dart:238-241）
 */
async function playbackPost(stage, label, endpoint, body, parse, headers, attempt = 1, forDownload = false) {
  const response = await http.postJson(endpoint, body, forDownload ? { ...headers, 'User-Agent': DOWNLOAD_API_UA } : headers);
  const status = response.status;
  if (status === 401) throw new LoginRequired('夸克 登录已失效，请重新网页登录');
  let json;
  try {
    json = response.json;
  } catch {
    throw new QuarkPlaybackResponseError(`夸克${label}响应格式无效（HTTP ${status}）`);
  }
  const code = parseInt(jStr(json, 'code'), 10);
  const businessStatus = parseInt(jStr(json, 'status'), 10);
  if (status === 401 || businessStatus === 401 || code === 31001) {
    throw new LoginRequired('夸克 登录已失效，请重新网页登录');
  }
  if (!response.successful || code !== 0 || ('status' in json && businessStatus !== 200)) {
    throw new QuarkPlaybackResponseError(
      `夸克${label}失败（HTTP ${status}${Number.isNaN(code) ? '' : `，服务码 ${code}`}），请稍后重试`,
    );
  }
  // 其余异常（网络失败等）原样透传，对应 wenxi 的 rethrow
  return parse(json.data);
}

/** @returns {{id: string, conversation: string}} */
function playbackMessage(data, fid, fallbackConversation = PC_CONVERSATION) {
  const root = playbackObject(data);
  const raw = root.send_msg_list;
  const messages = Array.isArray(raw) ? raw.map(playbackObject) : [playbackObject(raw ?? root)];
  const item = playbackSelect(messages, fid, '快传消息');
  const id = ifEmpty(ifEmpty(identifier(item.store_msg_id), identifier(item.msg_id)), identifier(item.id));
  if (!id) throw new QuarkPlaybackResponseError('夸克快传准备未返回消息标识，请稍后重试');
  const type = item.conversation_type ?? root.conversation_type;
  if (type !== null && type !== undefined && String(type) !== '3') {
    throw new QuarkPlaybackResponseError('夸克快传会话类型不匹配，请稍后重试');
  }
  return {
    id,
    // wenxi 2.6.0 _message 的 fallbackConversation：下载通道回自有会话，播放回 PC 会话
    conversation: ifEmpty(ifEmpty(identifier(item.conversation_id), identifier(root.conversation_id)), fallbackConversation),
  };
}

function playbackDownloadItem(data, fid) {
  const root = playbackObject(data);
  const raw = Array.isArray(data) ? data : (root.data ?? root);
  const items = Array.isArray(raw) ? raw.map(playbackObject) : [playbackObject(raw)];
  const item = playbackSelect(items, fid, '播放地址');
  const url = ifEmpty(jStr(item, 'download_url'), jStr(item, 'url'));
  let uri = null;
  try {
    uri = new URL(url);
  } catch {
    uri = null;
  }
  if (!uri || !['http:', 'https:'].includes(uri.protocol) || !uri.hostname || uri.username || /[\x00-\x20\x7f]/.test(url)) {
    throw new QuarkPlaybackResponseError('夸克快传未返回有效播放地址，请稍后重试');
  }
  const size = tryInt(jStr(item, 'size'));
  // wenxi：解析失败按 -1 处理，同样判为无效
  if ('size' in item && (size === null || size < 0)) {
    throw new QuarkPlaybackResponseError('夸克播放文件大小无效，请刷新文件列表');
  }
  return { ...item, download_url: url };
}

/** 一次只请求一个文件：无 fid 的响应仅在它是唯一条目时可用，绝不在多文件间猜。 */
function playbackSelect(items, fid, label) {
  const identities = (item) => {
    const extra = playbackObject(item.extra);
    const custom = playbackObject(extra.custom_extra);
    return new Set(
      [item, playbackObject(item.file), playbackObject(custom.file)]
        .filter((node) => node.fid !== null && node.fid !== undefined)
        .map((node) => identifier(node.fid)),
    );
  };
  const matches = items.filter((item) => {
    const ids = identities(item);
    return ids.size === 1 && ids.has(fid);
  });
  if (matches.length === 1) return matches[0];
  if (matches.length === 0 && items.length === 1 && identities(items[0]).size === 0) return items[0];
  throw new QuarkPlaybackResponseError(`夸克${label}与所选文件不匹配，请刷新列表后重试`);
}

/** 部分响应把元数据序列化成 JSON：只解码已知容器，从不正则扫无关字段。 */
function playbackObject(value) {
  for (let depth = 0; depth < 2 && typeof value === 'string'; depth++) {
    if (value.length > 128 * 1024) return {};
    try {
      value = JSON.parse(value);
    } catch {
      return {};
    }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

/** @param {any} value */
function identifier(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  const text = String(value);
  if (!text || text.length > 512 || text === '0' || text.toLowerCase() === 'null' || /\s|[\x00-\x1f\x7f]/.test(text)) {
    return '';
  }
  return text;
}

module.exports = {
  QuarkUcDriver,
  PLATFORMS,
  TEMP_ROOT,
  QuarkUcCapacityExceeded,
  UcOriginalContentMismatch,
  ShareDirectUnavailable,
  QuarkPlaybackResponseError,
  quarkPlaybackResolve,
  fileMd5,
  isVideo,
  isNetwork,
};
