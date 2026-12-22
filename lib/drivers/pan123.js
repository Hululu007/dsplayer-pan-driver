'use strict';
// 123 云盘驱动（驱动 id '123'）。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/pan123.dart    Pan123Connector（签名/登录/分享/列表/转存/取链）
//   lib/domain/auth.dart              pan123 的 normalize / candidate / plausible / 网页登录目标
//   lib/data/resource_link_probe.dart _pan123（分享有效性检测）
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore/vault secret（pan123.access_token、
// pan123.login_uuid）并入凭据字段 loginUuid / accessToken，随 authPatch 回传由壳写回；
// owner 版本比对（samePan123Session）在单账号凭据下塌缩为「本请求的 auth 对象」。
// 未移植：上传、秒传、建分享、删除/移动/重命名（临时目录清理所需的 trash 除外）。

const { AsyncLocalStorage } = require('node:async_hooks');
const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jBool, jObj, ifEmpty, tryInt, query, newId, sleep } = require('../core/json');
const http = require('../core/http');
const { crc32 } = require('../core/crypto');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded } = require('../core/retry');
const links = require('../core/links');
const probe = require('../core/probe');
const webTokens = require('../core/web_tokens');
const { cloudChecksum } = require('../core/token_session');

const WEB_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36';
const DART_UA = 'Dart/3.12 (dart:io)';
const TEMP_ROOT = /^DsPlayer临时转存_[0-9a-f-]{36}$/;
const TASK_DELAY_MS = 1000;
// Personal file lists can return HTTP 200 with code 20101 for an expired login.
const EXPIRED_CODES = new Set([401, 20101]);
const AUTO_FAILED = '123 自动登录失败，请重新登录或切换网页登录';

const expired = () => new LoginRequired('123 登录已失效，请重新登录');
const autoFailed = () => new LoginRequired(AUTO_FAILED);

/** 限频（带 HTTP 状态，供 _listPage 判定重试）。 */
class Pan123RateLimited extends AppError {
  /** @param {number} status @param {string} [retryAfter] */
  constructor(status, retryAfter = '') {
    super('123 请求过于频繁，请稍后重试', { code: 'rate_limited', retryable: true });
    this.name = 'Pan123RateLimited';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

/** 直链协议是逐字段照抄的 JSON 串（token 里编码 s3/etag/storage）。 */
const encode = (value) => JSON.stringify(value);

/** pan123 的 4 位/8 位数字域名族 + 123pan.com/cn（wenxi models.dart 的 host 判定）。 */
function isPan123Host(host) {
  const normalized = host.toLowerCase().replace(/^www\./, '');
  return (
    /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)?123\d+\.(?:com|cn)$/.test(normalized) ||
    normalized === '123pan.com' ||
    normalized.endsWith('.123pan.com') ||
    normalized === '123pan.cn' ||
    normalized.endsWith('.123pan.cn')
  );
}

class Pan123Driver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function, taskDelayMs?: number, listDelayMs?: number}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.taskDelayMs = deps.taskDelayMs ?? TASK_DELAY_MS;
    this.listDelayMs = deps.listDelayMs ?? 600;
    // 测试注入点：列表限频退避（wenxi 固定 2/5/10s）
    this.retryDelaysMs = deps.retryDelaysMs ?? [2000, 5000, 10000];
    this.cloudUa = new CloudBrowserUa();
    this.zone = new AsyncLocalStorage();
    /** @type {Map<string, Promise<void>>} 密码重登按账号串行（对应 _refreshing） */
    this._refreshing = new Map();
    this._listingTail = Promise.resolve();
    /** @type {number|null} 下一次列表请求的最早时间戳 */
    this._nextListingAt = null;
    this._listingInterval = this.listDelayMs;
  }

  meta() {
    return {
      id: '123',
      label: '123网盘',
      version: '0.1.0',
      loginModes: ['web', 'password', 'token'],
      supportsShare: true,
      // 分享解析与检测游客可用；下载/播放必须登录（转存路线）
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/pan123.dart',
          'lib/domain/auth.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  webLogin() {
    return {
      url: 'https://yun.123pan.cn/',
      allowedHosts: ['yun.123pan.cn'],
      capture: 'localStorage',
      cookieDomains: ['https://yun.123pan.cn'],
      storageOrigins: ['https://yun.123pan.cn'],
      storageKeys: ['authorToken'],
      userAgent: WEB_UA,
      desktopMode: true,
      clearCookieDomains: [],
    };
  }

  // ───────── 凭据 ─────────

  plausible(raw) {
    const value = String(raw ?? '').trim();
    if (!value || /[\x00-\x1f\x7f-\x9f]/.test(value)) return false;
    return !['null', 'undefined', '""', 'Bearer'].includes(value);
  }

  normalize(raw) {
    let value = String(raw ?? '').trim();
    if (value.startsWith('"')) {
      try {
        value = JSON.parse(value).trim();
      } catch {
        value = '';
      }
    }
    value = value.replace(/^Bearer\s*/i, '').trim();
    requireThat(this.plausible(value), '请粘贴网页登录后的 authorToken');
    return value;
  }

  candidate(raw) {
    const value = this.normalize(raw);
    return { primary: value, accessToken: value, authType: 'webToken' };
  }

  /** 一次操作的工作凭据（AsyncLocalStorage 作用域，就地更新，结束回 authPatch）。 */
  async run(auth, action) {
    const nested = this.zone.getStore();
    if (nested) return action(nested);
    const working = { ...(auth ?? {}) };
    const result = await this.zone.run(working, () => action(working));
    const patch = Pan123Driver.changedKeys(auth ?? {}, working);
    if (patch && Object.keys(patch).length && result && typeof result === 'object' && !Array.isArray(result)) {
      result.authPatch = { ...(result.authPatch ?? {}), ...patch };
    }
    return result;
  }

  /** @param {Record<string, any>} before @param {Record<string, any>} after */
  static changedKeys(before, after) {
    const patch = {};
    for (const [k, v] of Object.entries(after ?? {})) {
      if (before?.[k] !== v) patch[k] = v;
    }
    return patch;
  }

  /** loginuuid：wenxi 存 vault secret（pan123.login_uuid），无状态化放进凭据字段。 */
  loginUuid(credential) {
    if (!credential.loginUuid) credential.loginUuid = newId().replaceAll('-', '');
    return credential.loginUuid;
  }

  /** @param {Record<string, any>} c */
  static hasPassword(c) {
    return !['webToken', 'passwordToken'].includes(String(c.authType ?? '')) && !!String(c.primary ?? '').trim() && !!String(c.secondary ?? '');
  }

  /** @param {Record<string, any>} c */
  static tokenValue(c) {
    const access = String(c.accessToken ?? '');
    if (access) return access;
    return ['webToken', 'passwordToken'].includes(String(c.authType ?? '')) ? String(c.primary ?? '') : '';
  }

  /** JWT exp 元数据只用于排期续期，服务端仍会校验（对应 _expiresSoon）。 */
  _expiresSoon(token) {
    const parts = String(token).split('.');
    if (parts.length !== 3 || token.length > 16384) return false;
    try {
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      const expiry = parseInt(String(payload.exp ?? ''), 10);
      return !Number.isNaN(expiry) && expiry <= Math.floor((this.now() + 60000) / 1000);
    } catch {
      return false;
    }
  }

  // ───────── 协议 ─────────

  /**
   * 签名头（对应 makeSign：时间戳映射字母表 → auth-key，crc32 串接 → auth-value）。
   * @param {string} path @param {{epochSeconds?: number, random?: number}} [options]
   * @returns {[string, string]} [authKey, authValue]
   */
  static makeSign(path, options = {}) {
    const seconds = options.epochSeconds ?? Math.floor(Date.now() / 1000);
    const stamp = new Date((seconds + 57600) * 1000);
    const two = (v) => String(v).padStart(2, '0');
    const minute = `${stamp.getUTCFullYear()}${two(stamp.getUTCMonth() + 1)}${two(stamp.getUTCDate())}${two(stamp.getUTCHours())}${two(stamp.getUTCMinutes())}`;
    const table = 'adefghlmyijnopkqrstubcvwsz';
    const authKey = crc32(minute.split('').map((d) => table[Number(d)]).join('')).toString(16);
    const nonce = options.random ?? Math.floor(Math.random() * 10000000);
    return [authKey, `${seconds}-${nonce}-${crc32(`${seconds}|${nonce}|${path}|web|3|${authKey}`).toString(16)}`];
  }

  /** @param {string} token @param {string} path @param {Record<string, any>} credential */
  async authHeaders(token, path, credential) {
    const sign = Pan123Driver.makeSign(path);
    return {
      platform: 'web',
      'app-version': '3',
      authorization: `Bearer ${token}`,
      loginuuid: this.loginUuid(credential),
      'auth-key': sign[0],
      'auth-value': sign[1],
      'User-Agent': WEB_UA,
      Accept: 'application/json, text/plain, */*',
      'Content-Type': 'application/json;charset=UTF-8',
    };
  }

  _send(method, url, headers, { body, read = false } = {}) {
    return this.cloudUa
      .send(
        'pan123',
        method,
        url,
        headers,
        (address, sent) =>
          read ? guarded(() => http.request(method, address, { body, headers: sent, followRedirects: false })) : http.request(method, address, { body, headers: sent, followRedirects: false }),
        { credential: this.zone.getStore() ?? null, read: read && (method === 'GET' || method === 'HEAD') },
      )
      .then(({ response }) => response);
  }

  /** @param {import('../core/http').HttpResult} result */
  _response(result) {
    if (result.status === 401) throw expired();
    if (result.status === 429) throw new Pan123RateLimited(429, result.header('retry-after'));
    if (result.status >= 500) {
      throw new AppError(`123 服务暂时不可用（HTTP ${result.status}）`, { code: 'transient', retryable: true });
    }
    const json = result.json;
    requireThat(result.successful, ifEmpty(jStr(json, 'message'), `123 请求失败（HTTP ${result.status}）`));
    return json;
  }

  /** @param {Record<string, any>} j */
  _check(j) {
    const code = jInt(j, 'code', -1);
    if (EXPIRED_CODES.has(code)) throw expired();
    if (code === 100011 || code === 429) throw new Pan123RateLimited(429);
    requireThat(code === 0, ifEmpty(jStr(j, 'message'), `123 请求失败（code=${code}）`));
    return j;
  }

  /**
   * 授权请求（对应 _authorized）：密码账号在令牌缺失/临期/被拒时自动重登，
   * 二次失败置 autoLoginBlocked。
   * @param {Record<string, any>} credential @param {(token: string) => Promise<import('../core/http').HttpResult>} send
   */
  async _authorized(credential, send) {
    const hasPassword = Pan123Driver.hasPassword(credential);
    if (credential.autoLoginBlocked === '1') throw autoFailed();
    let value = Pan123Driver.tokenValue(credential);
    let renewed = false;
    if (hasPassword && (!value || this._expiresSoon(value))) {
      await this._renew(credential, value);
      value = Pan123Driver.tokenValue(credential);
      renewed = true;
    }
    if (!value) throw expired();

    const attempt = async (token) => {
      const json = this._response(await send(token));
      if (EXPIRED_CODES.has(jInt(json, 'code', -1))) throw expired();
      return json;
    };
    try {
      return await attempt(value);
    } catch (e) {
      if (!(e instanceof LoginRequired)) throw e;
      if (!hasPassword) throw e;
      if (renewed) {
        credential.autoLoginBlocked = '1';
        throw autoFailed();
      }
    }
    await this._renew(credential, value);
    try {
      // 只有明确的鉴权拒绝才重试；网络错误与限频绝不重放写请求
      return await attempt(Pan123Driver.tokenValue(credential));
    } catch (e) {
      if (e instanceof LoginRequired) {
        credential.autoLoginBlocked = '1';
        throw autoFailed();
      }
      throw e;
    }
  }

  /** 密码重登（对应 _renew + _performRenewal，按账号串行）。 */
  async _renew(credential, rejectedToken) {
    if (credential.autoLoginBlocked === '1') throw autoFailed();
    if (!Pan123Driver.hasPassword(credential)) throw expired();
    const value = Pan123Driver.tokenValue(credential);
    if (value && value !== rejectedToken) return;
    const key = `${credential.primary}|${credential.secondary}`;
    const pending = this._refreshing.get(key);
    const shared =
      pending ??
      (async () => {
        try {
          await this._performRenewal(credential);
        } finally {
          this._refreshing.delete(key);
        }
      })();
    if (!pending) this._refreshing.set(key, shared);
    await shared;
  }

  async _performRenewal(credential) {
    try {
      const value = await this._passwordToken(credential.primary, credential.secondary);
      const data = await this._userToken(value);
      try {
        this.quota(data);
      } catch {
        requireThat(jStr(data, 'Nickname'), '123 未返回有效账号信息');
      }
      const identity = Pan123Driver.userId(data);
      requireThat(!credential.userId || identity === credential.userId, '123 登录账号校验不一致');
      credential.accessToken = value;
      if (identity) credential.userId = identity;
    } catch {
      credential.autoLoginBlocked = '1';
      throw autoFailed();
    }
  }

  /**
   * 密码换令牌（对应 _passwordToken）。
   * @param {string} username @param {string} password
   */
  async _passwordToken(username, password) {
    requireThat(String(username).trim() && password, '请输入 123 账号和密码');
    requireThat(String(username).trim().length <= 254 && password.length <= 256, '账号或密码过长');
    const result = await this._send('POST', 'https://user.123pan.cn/api/user/sign_in', {
      platform: 'web',
      'app-version': '132',
      loginuuid: this.loginUuid(this.zone.getStore() ?? {}),
      Origin: 'https://user.123pan.cn',
      Referer: 'https://user.123pan.cn/',
      'User-Agent': WEB_UA,
    }, { body: encode({ passport: String(username).trim(), password, remember: false }) });
    requireThat(result.status < 300 || result.status >= 400, '123 登录接口发生变化，请稍后重试');
    requireThat(result.status !== 429, '123 登录请求过于频繁，请稍后重试');
    requireThat(result.status < 500, '123 登录服务暂时不可用，请稍后重试');
    const j = result.json;
    if (!result.successful || jInt(j, 'code', -1) !== 200) {
      const code = jInt(j, 'code', -1);
      const msg = jStr(j, 'message');
      // 绝不透出原始登录响应：其中可能回显账号密码
      throw new AppError(
        code === 429 || /频繁|频率|次数|稍后/.test(msg)
          ? '123 登录请求过于频繁，请稍后重试'
          : /验证码|滑块|安全验证|验证失败|captcha|verify/i.test(msg)
            ? '123 要求额外安全验证，请切换网页登录完成验证'
            : /冻结|封禁|封停|注销|禁用/.test(msg)
              ? '123 账号暂时不可登录，请先在官方客户端检查账号状态'
              : '123 登录失败，请检查账号和密码后重试',
      );
    }
    const value = jStr(jObj(j, 'data'), 'token');
    requireThat(value && value.length <= 16384 && !/[\x00-\x20\x7f]/.test(value), '123 登录未返回有效令牌');
    return value;
  }

  /** @param {string} value */
  async _userToken(value) {
    const json = this._check(
      this._response(
        await this._send('GET', 'https://yun.123pan.cn/b/api/user/info', await this.authHeaders(value, '/b/api/user/info', this.zone.getStore() ?? {}), { read: true }),
      ),
    );
    return Pan123Driver.userData(json);
  }

  /** @param {Record<string, any>} json */
  static userData(json) {
    const data = json.data;
    requireThat(data && typeof data === 'object' && !Array.isArray(data) && Object.keys(data).length > 0, '123 用户信息响应不完整');
    return data;
  }

  /** @param {Record<string, any>} data */
  static userId(data) {
    return ifEmpty(ifEmpty(ifEmpty(jStr(data, 'UID'), jStr(data, 'Uid')), ifEmpty(jStr(data, 'uid'), ifEmpty(jStr(data, 'UserId'), jStr(data, 'userId')))));
  }

  /** @param {Record<string, any>} data */
  quota(data) {
    const used = tryInt(jStr(data, 'SpaceUsed'));
    const permanent = tryInt(jStr(data, 'SpacePermanent'));
    const temporary = tryInt(jStr(data, 'SpaceTemp', '0'));
    requireThat(
      used !== null && used >= 0 && permanent !== null && permanent >= 0 && temporary !== null && temporary >= 0 && permanent + temporary > 0,
      '123 未返回有效容量，请重试',
    );
    return { name: ifEmpty(jStr(data, 'Nickname'), '123 用户'), used, total: permanent + temporary };
  }

  /**
   * 账号信息（对应 _user / getAuth：走 _authorized，临期自动重登）。
   * @param {Record<string, any>} credential
   */
  async _user(credential) {
    const json = this._check(
      await this._authorized(credential, async (token) =>
        this._send('GET', 'https://yun.123pan.cn/b/api/user/info', await this.authHeaders(token, '/b/api/user/info', credential), { read: true }),
      ),
    );
    return Pan123Driver.userData(json);
  }

  /** 校验凭据并返回账号（对应 authenticate）。 */
  async authenticate(credential) {
    let value = Pan123Driver.tokenValue(credential);
    if (!value && Pan123Driver.hasPassword(credential)) {
      value = await this._passwordToken(credential.primary, credential.secondary);
      credential.accessToken = value;
    }
    if (!value) throw expired();
    const data = await this._userToken(value);
    let account;
    try {
      account = this.quota(data);
    } catch {
      requireThat(jStr(data, 'Nickname'), '123 未返回有效账号信息');
      account = { name: jStr(data, 'Nickname') };
    }
    const userId = Pan123Driver.userId(data);
    return {
      credentials: userId ? { ...credential, userId } : { ...credential },
      account,
    };
  }

  // ───────── 分享 ─────────

  /** @param {string} url */
  shareId(url) {
    let uri = null;
    try {
      uri = new URL(String(url ?? ''));
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || !isPan123Host(uri.hostname)) return null;
    return links.pathId(url, '/(?:s|123pan)/([A-Za-z0-9_-]+)') ?? links.queryId(url, 'sk');
  }

  /**
   * 分享文件列表（对应 _shareFiles，匿名）。
   * @param {string} key @param {string} password @param {string} parent @param {number} page
   */
  async _shareFiles(key, password, parent, page) {
    const data = jObj(
      await this._listPage(async () =>
        this._response(
          await this._send('GET', query('https://yun.123pan.cn/b/api/share/get', {
            limit: 100,
            next: 0,
            orderBy: 'file_name',
            orderDirection: 'asc',
            shareKey: key,
            ParentFileId: parent,
            Page: page,
            ...(password ? { SharePwd: password } : {}),
          }), { 'User-Agent': DART_UA }),
        ),
      ),
      'data',
    );
    requireThat(!jBool(data, 'Expired'), '123 分享已失效');
    return data;
  }

  /**
   * 列表全局限速（对应 _listPage：全局闸 + 自适应间隔 + 2/5/10s 退避，最多重试两次）。
   * @template T @param {() => Promise<T>} read
   */
  _listPage(read) {
    const run = async () => {
      for (let attempt = 0; ; attempt++) {
        const remaining = this._nextListingAt === null ? 0 : this._nextListingAt - this.now();
        if (remaining > 0) await sleep(remaining);
        this._nextListingAt = this.now() + this._listingInterval;
        try {
          return this._check(await read());
        } catch (e) {
          if (!(e instanceof Pan123RateLimited)) throw e;
          if (this._listingInterval < 1000) this._listingInterval = 1000;
          let delay = this.retryDelaysMs[Math.min(attempt, 2)];
          const seconds = tryInt(String(e.retryAfter ?? '').trim());
          if (seconds !== null && seconds >= 0) delay = Math.max(delay, seconds * 1000);
          this._nextListingAt = this.now() + delay;
          // 只有列表读请求重放，最多两次
          if (attempt >= 2) throw e;
        }
      }
    };
    const result = this._listingTail.then(run);
    this._listingTail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /** 缩略图只取已识别的缩略变体（对应 _thumbnail）。 */
  static thumbnail(item) {
    const url = jStr(item, 'DownloadUrl');
    let uri = null;
    try {
      uri = new URL(url);
    } catch {
      return '';
    }
    if (!['https:', 'http:'].includes(uri.protocol) || !uri.hostname || uri.username) return '';
    if (/_24_24$/.test(uri.pathname)) {
      const next = new URL(uri.toString());
      next.pathname = uri.pathname.replace(/_24_24$/, '_70_70');
      next.searchParams.set('w', '70');
      next.searchParams.set('h', '70');
      if (!next.searchParams.has('trade_key')) next.searchParams.set('trade_key', '123pan-thumbnail');
      return next.toString();
    }
    return uri.searchParams.get('trade_key') === '123pan-thumbnail' ? uri.toString() : '';
  }

  /**
   * 文件列表归一（对应 _files）。
   * @param {Record<string, any>} data @param {string} parent
   */
  static files(data, parent) {
    const raw = data.InfoList && typeof data.InfoList === 'object' && !Array.isArray(data.InfoList)
      ? data.InfoList.list
      : (data.InfoList ?? data.infoList);
    requireThat(Array.isArray(raw), '123 文件列表响应不完整，请刷新重试');
    return raw
      .filter((j) => j && typeof j === 'object' && !Array.isArray(j))
      .map((j) => {
        requireThat(jStr(j, 'FileId'), '123 文件标识缺失，请刷新列表');
        const etag = jStr(j, 'Etag');
        const isMd5 = /^[A-Fa-f0-9]{32}$/.test(etag);
        return {
          id: jStr(j, 'FileId'),
          name: jStr(j, 'FileName'),
          displayName: null,
          size: jInt(j, 'Size'),
          isDirectory: jInt(j, 'Type') === 1,
          parentId: ifEmpty(jStr(j, 'ParentFileId'), parent),
          token: encode({ s3: jStr(j, 'S3KeyFlag'), etag, storage: jStr(j, 'StorageNode') }),
          modifiedAt: jStr(j, 'UpdateAt'),
          thumbnailUrl: Pan123Driver.thumbnail(j),
          hashType: isMd5 ? 'md5' : null,
          hashValue: isMd5 ? etag : null,
        };
      });
  }

  /**
   * 列目录（对应 list）。
   * @param {any} share @param {string} parent @param {Record<string, any>|null} auth
   */
  async _list(share, parent, auth) {
    const isShare = share.mode === 'share';
    requireThat(isShare || auth != null, '请先登录 123 网盘');
    const all = [];
    const seen = new Set();
    let cursor = '0';
    for (let page = 1; page <= 100; page++) {
      const data = isShare
        ? await this._shareFiles(share.metadata.shareKey, share.metadata.passcode ?? '', parent, page)
        : jObj(
            await this._listPage(async () =>
              this._check(
                await this._authorized(auth, async (token) =>
                  this._send(
                    'GET',
                    query('https://yun.123pan.cn/b/api/file/list/new', {
                      driveId: 0,
                      limit: 100,
                      next: cursor,
                      orderBy: 'update_time',
                      orderDirection: 'desc',
                      parentFileId: parent,
                      trashed: false,
                      SearchData: '',
                      Page: 1,
                      OnlyLookAbnormalFile: 0,
                      event: 'homeListFile',
                      operateType: 1,
                      inDirectSpace: false,
                    }),
                    await this.authHeaders(token, '/b/api/file/list/new', auth),
                    { read: true },
                  ),
                ),
              ),
            ),
            'data',
          );
      const batch = Pan123Driver.files(data, parent);
      const fresh = batch.filter((f) => !seen.has(f.id) && seen.add(f.id));
      all.push(...fresh);
      if (!batch.length || !fresh.length || jStr(data, 'Next') === '-1') break;
      // 个人盘用服务端游标（含显式空串）；分享页保持 next=0 递增 Page（YunX）
      cursor = jStr(data, 'Next');
      requireThat(page < 100, '目录文件过多，请缩小范围后重试');
    }
    return all;
  }

  async shareResolve({ url, password = '', auth = null }) {
    const shareId = this.shareId(url);
    requireThat(shareId, '123 分享链接缺少分享 Key');
    const data = await this._shareFiles(shareId, password, '0', 1);
    const files = Pan123Driver.files(data, '0');
    const share = {
      mode: 'share',
      title: files.length ? files[0].name : '123 分享',
      rootId: '0',
      metadata: { shareKey: shareId, passcode: password },
      sourceLink: { url, shareId, passcode: password },
    };
    return { share, files, authPatch: {} };
  }

  async shareList({ share, parent = '', auth = null }) {
    return this.run(auth, async (credential) => ({
      files: await this._list(share, ifEmpty(String(parent ?? ''), share.rootId), share.mode === 'share' ? null : credential),
    }));
  }

  // ───────── 取链 ─────────

  /** DownloadUrl 是 base64 包装（对应 decodeDownloadUrl）。 */
  static decodeDownloadUrl(value) {
    try {
      const input = String(value ?? '').trim();
      if (!input) return null;
      const raw = input.includes('://') ? new URL(input).searchParams.get('params') : input;
      if (!raw) return null;
      const decoded = Buffer.from(raw, 'base64').toString('utf8');
      let uri = null;
      try {
        uri = new URL(decoded);
      } catch {
        return null;
      }
      return ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username ? decoded : null;
    } catch {
      return null;
    }
  }

  /** 下载地址逐跳跟随 JSON 中转（对应 _follow）。 */
  async _follow(initial) {
    let current = initial;
    for (let i = 0; i < 5; i++) {
      let uri = null;
      try {
        uri = new URL(current);
      } catch {
        uri = null;
      }
      requireThat(uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username, '123 返回的下载地址无效');
      try {
        const r = await guarded(() => this._send('GET', current, { Referer: 'https://yun.123pan.cn/', 'User-Agent': DART_UA }, { read: true }));
        if (!r.body.trimStart().startsWith('{')) return current;
        const next = jStr(jObj(r.json, 'data'), 'redirect_url');
        if (!next || next === current) return current;
        current = next;
      } catch {
        return current;
      }
    }
    throw new AppError('123 下载地址跳转过多，请重新获取');
  }

  /**
   * 个人盘取链（对应 download 的 personal 分支）。
   * @param {any} file @param {Record<string, any>} credential
   */
  async _personalDownload(file, credential) {
    const p = Pan123Driver.parts(file.token);
    const endpoint = 'https://yun.123pan.cn/api/file/download_info';
    const data = jObj(
      this._check(
        await this._authorized(credential, async (token) =>
          this._send('POST', endpoint, await this.authHeaders(token, '/api/file/download_info', credential), {
            body: encode({
              driveId: 0,
              type: 0,
              etag: jStr(p, 'etag'),
              fileId: tryInt(file.id) ?? 0,
              s3keyFlag: jStr(p, 's3'),
              fileName: file.name,
              size: file.size,
            }),
            read: true,
          }),
        ),
      ),
      'data',
    );
    const wrapped = jStr(data, 'DownloadUrl');
    requireThat(wrapped, '123 没有返回下载信息');
    const decoded = Pan123Driver.decodeDownloadUrl(wrapped);
    if (!decoded) {
      let wrappedUri = null;
      try {
        wrappedUri = new URL(wrapped);
      } catch {
        wrappedUri = null;
      }
      requireThat(wrappedUri, '123 返回的下载地址无效');
      requireThat(!wrappedUri.pathname.includes('download-v2'), '123 下载包装地址无法解码，请重新获取');
    }
    const direct = await this._follow(decoded ?? wrapped);
    const etag = jStr(p, 'etag');
    const md5 = /^[A-Fa-f0-9]{32}$/.test(etag) ? etag : null;
    return {
      url: direct,
      fileName: file.name,
      expectedSize: file.size,
      checksumType: md5 ? 'md5' : null,
      checksumValue: md5,
      headers: { Referer: 'https://yun.123pan.cn/', 'User-Agent': WEB_UA },
    };
  }

  /** @param {string} value */
  static parts(value) {
    try {
      const parsed = JSON.parse(String(value ?? '{}'));
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }

  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    return this.run(auth, async (credential) => {
      let spec;
      if (share.mode === 'share') {
        requireThat(credential && Object.keys(credential).length, '分享下载需要先登录网盘账号');
        spec = await this._transferDownload(share, file, credential);
      } else {
        requireThat(credential && Object.keys(credential).length, '123 下载需要登录账号');
        spec = await this._personalDownload(file, credential);
      }
      return Pan123Driver.specOut(spec);
    });
  }

  /** 分享转存取链（对应 _transferDownload）。 */
  async _transferDownload(share, file, credential) {
    const personal = { mode: 'personal', rootId: '0', metadata: {} };
    const name = `DsPlayer临时转存_${newId()}`;
    const directory = await this._temporaryFolder(personal.rootId, name, credential);
    const cleanup = { drive: 'pan123', args: { folderId: directory, name, auth: { ...credential } } };
    const token = this.stageCleanup(cleanup) ?? null;
    cleanup.token = token ?? undefined;
    try {
      await this.saveShareIn(share, [file], directory, credential);
      const transferred = await this._waitCopied(personal, file, directory, credential);
      const spec = await this._personalDownload(transferred, credential);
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

  /** 建目录走 upload_request 的 type:1（对应 _temporaryFolder）。 */
  async _temporaryFolder(parent, name, credential) {
    const data = jObj(
      this._check(
        await this._authorized(credential, async (token) =>
          this._send('POST', 'https://yun.123pan.cn/b/api/file/upload_request', await this.authHeaders(token, '/b/api/file/upload_request', credential), {
            body: encode({
              driveId: 0,
              parentFileId: tryInt(parent) ?? 0,
              fileName: name,
              size: 0,
              type: 1,
              etag: '',
              duplicate: 1,
              NotReuse: true,
              RequestSource: null,
            }),
          }),
        ),
      ),
      'data',
    );
    const id = ifEmpty(ifEmpty(jStr(jObj(data, 'Info'), 'FileId'), jStr(data, 'FileId')), jStr(data, 'fileId'));
    const parsed = tryInt(id);
    requireThat(parsed !== null && parsed > 0, '123 未返回临时目录 ID');
    return id;
  }

  /** 分享转存（对应 saveShare）。 */
  async saveShareIn(share, files, target, credential) {
    requireThat(share.mode === 'share', '请打开分享链接');
    requireThat(files.length, '请选择要转存的文件');
    for (const f of files) {
      const p = Pan123Driver.parts(f.token);
      const node = jStr(p, 's3').split('-')[0];
      requireThat(/^[A-Za-z0-9]+$/.test(node), '无法识别 123 分享节点');
      const j = await this._authorized(credential, (auth) =>
        this._send('POST', `https://${node}.mshare.123pan.cn/b/api/restful/goapi/v1/file/copy/save`, {
          Authorization: `Bearer ${auth}`,
          LoginUuid: this.loginUuid(credential),
          platform: 'web',
          'User-Agent': DART_UA,
        }, {
          body: encode({
            fileList: [
              {
                fileID: tryInt(f.id) ?? 0,
                fileId: tryInt(f.id) ?? 0,
                size: f.size,
                etag: jStr(p, 'etag'),
                type: f.isDirectory ? 1 : 0,
                parentFileID: tryInt(target) ?? 0,
                parentFileId: tryInt(target) ?? 0,
                fileName: f.name,
                driveID: 0,
                driveId: 0,
                s3keyFlag: jStr(p, 's3'),
                S3KeyFlag: jStr(p, 's3'),
                StorageNode: jStr(p, 'storage'),
              },
            ],
            shareKey: share.metadata.shareKey,
            sharePwd: share.metadata.passcode ?? '',
            currentLevel: 1,
            superAdmin: null,
          }),
        }),
      );
      this._check(j);
      const taskId = jStr(jObj(j, 'data'), 'taskID');
      requireThat(taskId && taskId !== '0', '123 转存未返回任务 ID');
      await this.pollCopySave(node, taskId, credential);
    }
  }

  /** 转存任务轮询（对应 pollCopySave）。 */
  async pollCopySave(node, taskId, credential) {
    for (let attempt = 0; attempt < 15; attempt++) {
      await sleep(this.taskDelayMs);
      const data = jObj(
        this._check(
          await this._authorized(credential, (auth) =>
            this._send('GET', query(`https://${node}.mshare.123pan.cn/b/api/restful/goapi/v1/file/copy/save/get`, { taskID: taskId }), {
              Authorization: `Bearer ${auth}`,
              LoginUuid: this.loginUuid(credential),
              platform: 'web',
              'User-Agent': DART_UA,
            }, { read: true }),
          ),
        ),
        'data',
      );
      const state = jStr(data, 'state').toLowerCase();
      requireThat(
        !['failed', 'error', 'cancelled'].includes(state) && ![4, 5, -1].includes(jInt(data, 'status')) && jInt(data, 'error_code') === 0,
        ifEmpty(jStr(data, 'message'), '123 转存任务失败'),
      );
      if (
        jBool(data, 'finished') ||
        [2, 3].includes(jInt(data, 'status')) ||
        ['success', 'done', '2'].includes(state) ||
        ['newFileId', 'FileId', 'fileId'].some((key) => jStr(data, key))
      ) {
        return;
      }
    }
    throw new AppError('123 转存任务超时，请稍后刷新网盘确认');
  }

  /** 等转存文件可见（对应 OperationStage.waitTransfer 段）。 */
  async _waitCopied(personal, file, directory, credential) {
    for (let attempt = 0; attempt < 8; attempt++) {
      const matches = (await this._list(personal, directory, credential)).filter(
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

  // ───────── 临时目录清理 ─────────

  /** @param {any} credential @param {any[]} files 对应 delete（trash）。 */
  async _trash(credential, files) {
    const j = await this._authorized(credential, async (token) =>
      this._send('POST', 'https://yun.123pan.cn/b/api/file/trash', await this.authHeaders(token, '/b/api/file/trash', credential), {
        body: encode({
          driveId: 0,
          fileTrashInfoList: files.map((f) => {
            const p = Pan123Driver.parts(f.token);
            return {
              FileId: tryInt(f.id) ?? 0,
              FileName: f.name,
              Type: f.isDirectory ? 1 : 0,
              Size: f.size,
              S3KeyFlag: jStr(p, 's3'),
              Etag: jStr(p, 'etag'),
            };
          }),
          operation: true,
          event: 'intoRecycle',
          operatePlace: 1,
          safeBox: false,
        }),
      }),
    );
    this._check(j);
  }

  /** 临时目录清理（契约 §六 B 形态；对应 deleteOrAcceptMissing + delete）。 */
  async runCleanup(args) {
    const credential = { ...(args.auth ?? {}) };
    requireThat(TEMP_ROOT.test(String(args.name ?? '')), '临时目录标识无效');
    let failed = null;
    try {
      await this._trash(credential, [{ id: args.folderId, name: args.name, isDirectory: true, size: 0, token: '' }]);
      return;
    } catch (e) {
      failed = e;
    }
    const personal = { mode: 'personal', rootId: '0', metadata: {} };
    const roots = await this._list(personal, '0', credential);
    if (!roots.some((f) => f.id === args.folderId)) return;
    throw failed;
  }

  // ───────── 个人盘 ─────────

  async personalList({ parent = '0', auth }) {
    requireThat(this._stored(auth), '请先登录 123 网盘');
    return this.run(auth, async (credential) => ({
      files: await this._list({ mode: 'personal', rootId: '0' }, ifEmpty(String(parent ?? '0'), '0'), credential),
    }));
  }

  /** @param {Record<string, any>|null} c 对应 LoginCredentials.stored 的 pan123 分支。 */
  _stored(c) {
    if (!c) return false;
    return !!String(c.accessToken ?? '') || (!!String(c.primary ?? '') && (c.authType === 'webToken' || !!String(c.secondary ?? '')));
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    requireThat(this._stored(auth), '请先登录 123 网盘');
    return this.shareFileUrl({ share: { mode: 'personal', rootId: '0', metadata: {} }, file, auth, forPlayback });
  }

  // ───────── 登录 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录 123 云盘', web: this.webLogin() };
      case 'token': {
        const fields = this.candidate(input.raw);
        return this._done(fields);
      }
      case 'password': {
        const username = String(input.username ?? '').trim();
        const password = String(input.password ?? '');
        requireThat(username && password, '请输入 123 账号和密码');
        return this.run({}, async (credential) => {
          const value = await this._passwordToken(username, password);
          const result = await this.authenticate({
            ...credential,
            primary: username,
            secondary: password,
            accessToken: value,
            authType: 'password',
          });
          return {
            kind: 'done',
            credentials: { ...result.credentials, username, secondary: password, authType: 'password' },
            account: result.account,
          };
        });
      }
      default:
        throw new AppError(`123 不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (data.mode !== 'web') throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    const raw = input?.webResult?.storage?.authorToken ?? (typeof input?.webResult?.value === 'string' ? input.webResult.value : '');
    if (!raw) return { kind: 'web', message: '请在网页中登录 123 云盘', web: this.webLogin() };
    const fields = this.candidate(raw);
    return this._done(fields);
  }

  async _done(credentials) {
    const result = await this.run(credentials, async (credential) => {
      const authenticated = await this.authenticate(credential);
      return {
        kind: 'done',
        credentials: this.cloudUa.bindCredential('pan123', authenticated.credentials),
        account: authenticated.account,
      };
    });
    return result;
  }

  // ───────── 账号 ─────────

  async probe({ auth }) {
    // wenxi account() → _user：临期/被拒时走 _authorized 的自动重登
    return this.run(auth, async (credential) => {
      const data = await this._user(credential);
      const account = this.quota(data);
      const identity = Pan123Driver.userId(data);
      if (identity) credential.userId = identity;
      return { ok: true, account, authPatch: Pan123Driver.changedKeys(auth ?? {}, credential) };
    });
  }

  // ───────── 分享有效性检测（对应 _pan123，匿名） ─────────

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    const shareId = this.shareId(item.url);
    if (!shareId) return probe.STATE.UNSUPPORTED;
    return probe.withBudget(async (http0) => {
      const value = await http0.json(
        query('https://yun.123pan.cn/b/api/share/get', {
          limit: 1,
          next: 0,
          orderBy: 'file_name',
          orderDirection: 'asc',
          shareKey: shareId,
          ParentFileId: '0',
          Page: 1,
          ...(item.password ? { SharePwd: item.password } : {}),
        }),
        { headers: { 'User-Agent': DART_UA } },
      );
      const error = probe.error(value, { success: new Set(['0']) });
      if (error) return error;
      const data = jObj(value, 'data');
      if (probe.flag(data.Expired)) return probe.STATE.INVALID;
      if (probe.flag(data.HasPwd) && !item.password) return probe.STATE.LOCKED;
      return probe.files(data.InfoList);
    });
  }
}

/** DownloadSpec → 对外取链结果（直链无显式有效期：取链即用，失败重取）。 */
Pan123Driver.specOut = (spec) => ({
  url: spec.url,
  headers: spec.headers,
  fileName: spec.fileName ?? null,
  expectedSize: spec.expectedSize ?? null,
  checksumType: spec.checksumType ?? null,
  checksumValue: spec.checksumValue ?? null,
  guestDownload: false,
  expiresAt: null,
  cleanupToken: spec.cleanup?.token ?? null,
});

module.exports = { Pan123Driver, Pan123RateLimited, isPan123Host, DART_UA, WEB_UA };
