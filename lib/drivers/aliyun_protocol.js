'use strict';
// 阿里云盘协议层。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/aliyun.dart         AliyunConnector（token 刷新 / 设备签名会话 /
//                                          分享解析 / 列目录 / 下载 / 播放 / 转存与清理）
//   lib/data/providers/aliyun_signature.dart  设备签名（secp256k1 可恢复签名，经 core/crypto）
//   lib/data/providers/aliyun_playback.dart   OpenList OAuth 播放路线（用户已拍板保留）
//   lib/domain/aliyun_share.dart           分享链接形态（/s/ 普通、/t/ 快传）
//   lib/data/resource_link_probe.dart      _aliyun（分享有效性检测，在 aliyun.js 里）
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore / checkpoint 版本比对替换为
// 「壳每次请求带 auth，响应回 authPatch」；请求地址、头、判据、重试与退避节奏、
// 错误文案全部原样保留。所有请求经 CloudBrowserUa（wenxi 里该连接器由 browser() 包装）。
// 未移植：上传、建分享、移动/重命名/删除、相册空间探测（_albumInfo，仅影响空间清单展示）、
// 快传的整包转存（saveFile）与快传文件浏览（本服务不对快传提供取链）。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, tryInt, jBool, jObj, ifEmpty, query, newId, sleep } = require('../core/json');
const http = require('../core/http');
const { TokenSessions, checkedCloudUrl, cloudChecksum, cloudFileName } = require('../core/token_session');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded, inRetryScope } = require('../core/retry');
const crypto = require('../core/crypto');

const API = 'https://api.aliyundrive.com';
const WEB = 'https://www.alipan.com';
const downloadCanary = 'client=Android,app=adrive,version=v4.1.0';
// OSS 在签名下载与视频地址里校验该 Referer（aliyun.dart:78）
const downloadReferer = 'https://www.aliyundrive.com/';
// WebLoginTarget.desktop + Chrome/131（aliyun.dart:79-80）
const userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const FAST_TRANSFER_CANARY = 'client=web,app=adrive,version=v0.0.1';
const FAST_TRANSFER_ERRORS = new Set([
  'ShareExpired',
  'ShareNotFound',
  'SharePunished',
  'ShareMaxSaveUserCountExceed',
  'ShareNoValidFile',
  'ShareTokenExpired',
  'ShareTokenInvalid',
  'ShareTokenlnvalid',
]);

const AUTH_ERROR_CODES = new Set(['AccessTokenInvalid', 'AccessTokenExpired', 'InvalidAccessToken']);
const DEVICE_ERROR_CODES = new Set([
  'DeviceSessionSignatureInvalid',
  'UserDeviceOffline',
  'DeviceSessionNotFound',
  'SignatureInvalid',
  'InvalidDeviceSession',
]);

// 临时转存根目录名（wenxi 为「AsterLink临时转存」，此处按本服务改名，行为一致）
const TEMP_PREFIX = 'DsPlayer临时转存_';
const TEMP_NAME_RE = /^DsPlayer临时转存_[0-9a-f-]{36}$/;
const VIDEO_EXTS = new Set(['mp4', 'mkv', 'avi', 'mov', 'flv', 'ts', 'm3u8', 'm4v', 'webm', 'wmv']);
const isVideo = (name) => VIDEO_EXTS.has(String(name).split('.').pop().toLowerCase());

class AliyunApiException extends AppError {
  /**
   * @param {string} message
   * @param {string} code
   * @param {{status?: number, retryAfter?: string}} [options]
   */
  constructor(message, code, { status, retryAfter = '' } = {}) {
    super(message, { code: 'app' });
    this.apiCode = code;
    this.apiStatus = status;
    this.retryAfter = retryAfter ?? '';
    this.name = 'AliyunApiException';
  }
  get rateLimited() {
    return (
      this.apiStatus === 429 ||
      String(this.apiCode).toLowerCase().includes('toomanyrequests') ||
      String(this.message).toLowerCase().includes('toomanyrequests')
    );
  }
}

class AliyunPlaybackApiException extends AppError {
  /** @param {string} message @param {string} code @param {{status: number}} options */
  constructor(message, code, { status }) {
    super(message);
    this.apiCode = code;
    this.apiStatus = status;
    this.name = 'AliyunPlaybackApiException';
  }
  get fileUnavailable() {
    return new Set(['NotFound.FileId', 'NotFound.DriveId', 'ForbiddenFileInTheRecycleBin']).has(this.apiCode);
  }
}

/** 分享链接形态（aliyun_share.dart）：/s/ 普通分享、/t/ 快传。 */
function parseShareLink(url) {
  let uri = null;
  try {
    uri = new URL(String(url ?? ''));
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
  const host = uri.hostname.toLowerCase();
  if (!['aliyundrive.com', 'alipan.com'].some((d) => host === d || host.endsWith(`.${d}`))) return null;
  const paths = [uri.pathname];
  if ((uri.pathname === '/' || uri.pathname === '') && uri.hash.slice(1).startsWith('/')) {
    try {
      paths.push(new URL(uri.hash.slice(1), WEB).pathname);
    } catch {
      /* 非法 hash 忽略 */
    }
  }
  for (const path of paths) {
    const match = /^\/(s|t)\/([A-Za-z0-9]+)(?=\/|$)/.exec(path);
    if (match) return { id: match[2], fastTransfer: match[1] === 't' };
  }
  return null;
}

/** 设备签名（aliyun_signature.dart）：对 sha256('{appId}:{deviceId}:{userId}:{nonce}') 直接签名。 */
const SIGNATURE_APP_ID = '5dde4e1bdf9e4966b387ba58f4b3fdc3';
function deviceSign({ privateKey, deviceId, userId, nonce = 0 }) {
  requireThat(/^[a-fA-F0-9]{64}$/.test(String(privateKey ?? '')), '阿里设备密钥格式无效，请重新登录');
  const digest = require('node:crypto').createHash('sha256').update(`${SIGNATURE_APP_ID}:${deviceId}:${userId}:${nonce}`, 'utf8').digest();
  const signed = crypto.secp256k1Sign(digest, Buffer.from(privateKey, 'hex'));
  return { signature: signed.signature.toString('hex'), publicKey: signed.publicKey };
}

const DEVICE_ID_RE = /^[A-Fa-f0-9]{32}\|0$/;

class AliyunProtocol {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanupDeps = deps.runCleanup ?? (async () => undefined);
    this.sessions = new TokenSessions({ key: 'aliyun', shortName: '阿里云盘' }, { now: this.now });
    this.playbackApi = new AliyunPlaybackApi(this, userAgent);
    this.cloudUa = new CloudBrowserUa();
    /** wenxi AsyncGate → 同实例串行链（设备会话与列表各一条，上一次失败不挡住下一次）。 */
    this._deviceTail = Promise.resolve();
    this._listTail = Promise.resolve();
    /** wenxi listRequestInterval=1s、_listRetryDelays=[2,5,10]（aliyun.dart:47,73）。 */
    this.listIntervalMs = 1000;
    this.listRetryDelaysS = [2, 5, 10];
    this.taskDelayMs = 750;
    this._listLastAt = 0;
  }

  /** 串行闸。@template T @param {Promise<void>} tail @param {() => Promise<T>} action */
  static gate(tail, action) {
    const result = tail.then(action);
    return result;
  }

  // ───────── HTTP（全部经 CloudBrowserUa.send：普通浏览器 UA 换池内身份） ─────────

  /**
   * @param {import('../core/http').HttpResult} unused
   * @param {Record<string, any>|null} credential
   */
  send(method, url, { body, headers, contentType, followRedirects = true, credential = null, read = false } = {}) {
    return this.cloudUa.send(
      'aliyun',
      method,
      url,
      headers ?? {},
      (address, sent) =>
        http.request(method, address, { body, headers: sent, contentType, followRedirects }),
      { credential, read },
    );
  }

  /** @param {Record<string, any>|null} credential @param {{userAgent: string|null}} out */
  trackUa(credential, out) {
    if (out.userAgent && out.userAgent !== credential?.browserUserAgent) {
      this._lastUserAgent = out.userAgent;
    }
  }

  /**
   *wenxi _headers（aliyun.dart:100-119）。
   * @param {{access: string, field: (k: string) => string}|null} session
   */
  headers(session, { shareToken = '', signature = null, canary } = {}) {
    const head = {
      'Content-Type': 'application/json',
      'User-Agent': userAgent,
      Referer: `${WEB}/`,
      Origin: WEB,
      'X-Canary': canary ?? 'client=web,app=adrive,version=v6.8.12',
      'X-Request-Id': newId(),
    };
    if (session) {
      head.Authorization = `Bearer ${session.access}`;
      head['X-Device-Id'] = session.field('deviceId');
      const sig = signature ?? session.field('signature');
      if (sig) head['X-Signature'] = sig;
    }
    if (shareToken) head['X-Share-Token'] = shareToken;
    return head;
  }

  /**wenxi _authError / _deviceError。 */
  authError(response, data) {
    return (
      (response.status === 401 && !FAST_TRANSFER_ERRORS.has(jStr(data, 'code'))) ||
      AUTH_ERROR_CODES.has(jStr(data, 'code'))
    );
  }

  deviceError(data) {
    return DEVICE_ERROR_CODES.has(jStr(data, 'code'));
  }

  /**
   *wenxi _checked（aliyun.dart:137-184）。
   * @param {import('../core/http').HttpResult} response
   */
  checked(response, data, { successCodes = new Set(['0']) } = {}) {
    if (this.authError(response, data)) {
      throw new LoginRequired('阿里云盘登录已过期，请重新网页登录');
    }
    const code = jStr(data, 'code');
    if (!response.successful || (code && !successCodes.has(code)) || data.success === false) {
      const messages = {
        'InvalidResource.SharePwd': '阿里分享提取码错误或缺失',
        'ShareLink.Cancelled': '阿里分享已取消',
        'ShareLink.Expired': '阿里分享已过期',
        'ShareLink.Forbidden': '阿里分享不可访问',
        'NotFound.ShareLink': '阿里分享不存在或已失效',
        ShareExpired: '阿里快传链接已过期，请让分享者重新发送',
        ShareNotFound: '阿里快传链接不存在或已取消',
        SharePunished: '阿里快传文件暂不可访问',
        ShareMaxSaveUserCountExceed: '阿里快传保存人数已达上限',
        ShareNoValidFile: '阿里快传中已没有可保存的文件',
        'NotFound.FileId': '阿里云盘文件已移动或删除',
        'QuotaExhausted.Drive': '阿里云盘空间不足',
        ForbiddenFileInTheRecycleBin: '文件已在回收站中',
      };
      const message =
        messages[code] ??
        (['ShareTokenExpired', 'ShareTokenInvalid', 'ShareTokenlnvalid'].includes(code)
          ? '阿里快传凭据已失效，请刷新链接后重试'
          : undefined) ??
        (['DeviceSessionSignatureInvalid', 'UserDeviceOffline'].includes(code)
          ? '阿里设备会话已失效，请重新登录'
          : undefined) ??
        ifEmpty(
          ifEmpty(jStr(data, 'display_message'), jStr(data, 'message')),
          `阿里云盘请求失败（HTTP ${response.status}${code ? `，${code}` : ''}）`,
        );
      throw new AliyunApiException(message, code, {
        status: response.status,
        retryAfter: response.header('retry-after'),
      });
    }
    return data;
  }

  /**wenxi _renew（aliyun.dart:186-204）。 @param {import('../core/token_session').TokenSession} session */
  async renew(session) {
    const out = await this.send('POST', 'https://auth.aliyundrive.com/v2/account/token', {
      body: JSON.stringify({ refresh_token: session.refresh, grant_type: 'refresh_token' }),
      headers: this.headers(null),
      contentType: 'application/json; charset=utf-8',
      credential: session.credential,
    });
    this.trackUa(session.credential, out);
    const response = out.response;
    if (response.status === 400 || response.status === 401) {
      throw new LoginRequired('阿里云盘登录凭据已失效，请重新网页登录');
    }
    const data = response.json;
    if (jStr(data, 'code') === 'InvalidParameter.RefreshToken') {
      throw new LoginRequired('阿里云盘登录凭据已失效，请重新网页登录');
    }
    await this.sessions.update(session, this.sessions.refreshedFields(session, this.checked(response, data)));
  }

  /**wenxi _device（aliyun.dart:206-270）。 */
  async device(session, { rejected = null } = {}) {
    const tail = this._deviceTail;
    const run = AliyunProtocol.gate(tail, () => this._deviceLocked(session, { rejected }));
    this._deviceTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async _deviceLocked(session, { rejected }) {
    if (
      rejected != null &&
      session.field('signature') &&
      rejected !== session.field('deviceSessionId')
    ) {
      return;
    }
    if (
      rejected == null &&
      session.field('signature') &&
      (tryInt(session.field('sessionExpiresAt')) ?? 0) > this.now() + 60000
    ) {
      return;
    }
    requireThat(session.field('userId'), '阿里云盘未返回账号标识，请重新登录');
    if (!session.field('deviceId') || !session.field('devicePrivateKey')) {
      await this.sessions.update(session, {
        ...(session.field('deviceId') ? {} : { deviceId: newId() }),
        ...(session.field('devicePrivateKey') ? {} : { devicePrivateKey: crypto.secp256k1PrivateKey() }),
      });
    }
    const signed = deviceSign({
      privateKey: session.field('devicePrivateKey'),
      deviceId: session.field('deviceId'),
      userId: session.field('userId'),
    });
    for (let attempt = 0; attempt < 2; attempt++) {
      const out = await this.send('POST', `${API}/users/v1/users/device/create_session`, {
        body: JSON.stringify({ deviceName: 'AsterLink', modelName: 'Windows网页版', pubKey: signed.publicKey }),
        headers: this.headers(session, { signature: signed.signature }),
        contentType: 'application/json; charset=utf-8',
        credential: session.credential,
      });
      this.trackUa(session.credential, out);
      const response = out.response;
      let data;
      try {
        data = response.json;
      } catch (e) {
        if (response.status !== 401) throw e;
        data = {};
      }
      if (this.authError(response, data) && attempt === 0 && session.refresh) {
        await this.renew(session);
        continue;
      }
      this.checked(response, data);
      requireThat(jBool(data, 'result'), '阿里设备会话创建失败，请在官网检查已登录设备后重新登录');
      await this.sessions.update(session, {
        signature: signed.signature,
        deviceSessionId: newId(),
        sessionExpiresAt: String(this.now() + 25 * 60 * 1000),
      });
      return;
    }
  }

  /**
   *wenxi _post（aliyun.dart:272-334）：先续 token / 设备会话，循环内 auth 错误强刷一次、
   * 设备错误重建一次，最多 3 轮。
   */
  async post(path, body, { session = null, read = false, signed = true, shareToken = '', canary } = {}) {
    if (session) {
      await this.sessions.fresh(session, (s) => this.renew(s));
      if (signed) await this.device(session);
    }
    let renewed = false;
    let deviceRenewed = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      const access = session?.access;
      const deviceSession = session?.field('deviceSessionId');
      const url = path.startsWith('https://') ? path : `${API}${path}`;
      const send = () =>
        this.send('POST', url, {
          body: JSON.stringify(body),
          headers: this.headers(session, { shareToken, signature: signed ? null : '', canary }),
          contentType: 'application/json; charset=utf-8',
          credential: session?.credential ?? null,
          read,
        });
      const out = await (read ? guarded(send) : send());
      this.trackUa(session?.credential ?? null, out);
      const response = out.response;
      let data;
      try {
        data = response.json;
      } catch (e) {
        if (response.status !== 401) {
          throw new AliyunApiException(`阿里云盘接口返回异常（HTTP ${response.status}）`, 'InvalidResponse', {
            status: response.status,
            retryAfter: response.header('retry-after'),
          });
        }
        data = {};
      }
      if (this.authError(response, data) && session && !renewed) {
        renewed = true;
        await this.sessions.fresh(session, (s) => this.renew(s), { force: true, rejectedAccess: access });
        continue;
      }
      if (this.deviceError(data) && session && signed && !deviceRenewed) {
        deviceRenewed = true;
        await this.device(session, { rejected: deviceSession });
        continue;
      }
      return this.checked(response, data);
    }
    throw new LoginRequired('阿里云盘会话失效，请重新网页登录');
  }

  /**wenxi _session：打开会话并在缺账号信息时补一次。 */
  async sessionOf(credential) {
    const session = this.sessions.open(credential ?? {});
    await this.sessions.fresh(session, (s) => this.renew(s));
    if (!session.field('userId')) await this.driveInfo(session);
    return session;
  }

  /**wenxi _driveInfo（aliyun.dart:346-367）。 */
  async driveInfo(session) {
    const data = await this.post('https://user.aliyundrive.com/v2/user/get', {}, { session, signed: false, read: true });
    requireThat(jStr(data, 'user_id'), '阿里云盘账号信息缺失');
    await this.sessions.update(session, {
      ...(jStr(data, 'user_id') ? { userId: jStr(data, 'user_id') } : {}),
      ...(ifEmpty(jStr(data, 'nick_name'), jStr(data, 'name'))
        ? { nickname: ifEmpty(jStr(data, 'nick_name'), jStr(data, 'name')) }
        : {}),
      ...Object.fromEntries(
        [
          ['default_drive_id', 'defaultDriveId'],
          ['resource_drive_id', 'resourceDriveId'],
          ['backup_drive_id', 'backupDriveId'],
        ].filter(([from]) => jStr(data, from)),
      ),
    });
    return data;
  }

  /**wenxi _account（aliyun.dart:369-391）。 */
  async account(session) {
    const info = await this.driveInfo(session);
    const data = await this.post('/v2/databox/get_personal_info', {}, { session, read: true });
    const space = jObj(data, 'personal_space_info');
    requireThat('used_size' in space && 'total_size' in space, '阿里云盘未返回有效容量信息');
    const nickname = ifEmpty(ifEmpty(jStr(info, 'nick_name'), jStr(info, 'name')), session.field('nickname'));
    return { name: nickname || '阿里云盘用户', used: jInt(space, 'used_size'), total: jInt(space, 'total_size') };
  }

  /**wenxi _spaces（aliyun.dart:466-483）。 */
  spaces(session) {
    const result = [];
    const ids = new Set();
    for (const [id, name] of [
      [session.field('resourceDriveId'), '资源库'],
      [ifEmpty(session.field('backupDriveId'), session.field('defaultDriveId')), '备份盘'],
      [session.field('defaultDriveId'), '个人盘'],
    ]) {
      if (id && !ids.has(id)) {
        ids.add(id);
        result.push({ id, name });
      }
    }
    requireThat(result.length, '阿里云盘未返回可用存储空间');
    return result;
  }

  /**wenxi _drive：校验个人盘空间归属。 @param {any} browse BrowseSession 形态对象 */
  driveOf(browse, token) {
    const id = browse.mode === 'personal' ? jStr(browse.metadata, 'driveId') : '';
    requireThat(id && this.spaces(token).some((space) => space.id === id), '阿里存储空间不属于当前账号，请重新打开网盘');
    return id;
  }

  // ───────── 分享 ─────────

  /**wenxi _shareToken（aliyun.dart:545-554）。 @param {any} browse */
  async shareTokenOf(browse) {
    const id = ifEmpty(jStr(browse.metadata, 'shareId'), jStr(browse.sourceLink, 'shareId'));
    requireThat(id, '阿里分享信息缺失，请重新解析');
    const data = await this.post(
      '/v2/share_link/get_share_token',
      { share_id: id, share_pwd: ifEmpty(jStr(browse.sourceLink, 'passcode'), jStr(browse.metadata, 'passcode')) },
      { read: true },
    );
    requireThat(jStr(data, 'share_token'), '阿里未返回分享凭据，请检查提取码');
    return jStr(data, 'share_token');
  }

  /**wenxi openShare（aliyun.dart:556-588）。 */
  async openShare(link, credential) {
    requireThat(link.shareId, '阿里分享链接无效');
    const route = parseShareLink(link.url);
    requireThat(route && route.id === link.shareId, '阿里分享链接无效');
    if (route.fastTransfer) {
      const data = await this.fastTransferInfo(route.id);
      return {
        mode: 'share',
        rootId: 'root',
        title: ifEmpty(jStr(data, 'name'), '阿里云盘快传'),
        sourceLink: link,
        metadata: { shareId: route.id, aliyunShareType: 'fastTransfer' },
      };
    }
    const data = await this.post('/adrive/v3/share_link/get_share_by_anonymous', { share_id: link.shareId }, { read: true });
    const browse = {
      mode: 'share',
      rootId: 'root',
      title: ifEmpty(jStr(data, 'share_name'), '阿里云盘分享'),
      sourceLink: link,
      metadata: { shareId: link.shareId, passcode: link.passcode ?? '' },
    };
    await this.shareTokenOf(browse);
    return browse;
  }

  /**wenxi _fastTransferInfo（aliyun.dart:590-606）。 */
  async fastTransferInfo(id) {
    requireThat(id, '阿里快传信息缺失，请重新解析');
    const data = await this.post('/adrive/v1/share/getByAnonymous', { share_id: id }, { read: true, canary: FAST_TRANSFER_CANARY });
    const list = Array.isArray(data.preview_file_list) ? data.preview_file_list : [];
    requireThat(
      jStr(data, 'share_id') === id && list.length > 0 && list.every((item) => item && typeof item === 'object' && !Array.isArray(item)),
      '阿里快传未返回有效文件信息，请刷新链接后重试',
    );
    return data;
  }

  /**wenxi file()（aliyun.dart:608-628）。 */
  fileOf(data, parent) {
    const checksum = cloudChecksum(ifEmpty(jStr(data, 'content_hash_name'), 'sha1'), jStr(data, 'content_hash'));
    requireThat(jStr(data, 'file_id') && jStr(data, 'name'), '阿里云盘返回的文件信息不完整');
    return {
      id: jStr(data, 'file_id'),
      name: jStr(data, 'name'),
      displayName: null,
      isDirectory: jStr(data, 'type') === 'folder',
      size: jInt(data, 'size'),
      parentId: ifEmpty(jStr(data, 'parent_file_id'), parent),
      token: '',
      modifiedAt: ifEmpty(jStr(data, 'updated_at'), jStr(data, 'created_at')),
      thumbnailUrl: jStr(data, 'thumbnail'),
      hashType: checksum[0],
      hashValue: checksum[1],
    };
  }

  /**wenxi _listRetryAfter（aliyun.dart:630-643），返回毫秒。 */
  listRetryAfterMs(value) {
    const seconds = parseInt(String(value ?? '').trim(), 10);
    if (!Number.isNaN(seconds) && seconds >= 0) return Math.min(seconds, 86400) * 1000;
    const t = Date.parse(String(value ?? ''));
    return Number.isNaN(t) ? 0 : Math.max(0, t - Date.now());
  }

  /**wenxi _listPage（aliyun.dart:645-742）：1s 节流 + 429 退避 2/5/10s。 */
  async listPage(path, body, { session = null, shareToken = '' } = {}) {
    const tail = this._listTail;
    const run = AliyunProtocol.gate(tail, async () => {
      let retries = 0;
      for (;;) {
        const waitMs = this.listIntervalMs - (this.now() - this._listLastAt);
        if (waitMs > 0) await sleep(waitMs);
        this._listLastAt = this.now();
        let limited = null;
        try {
          return await this.post(path, body, { session, shareToken, read: true });
        } catch (e) {
          if (!(e instanceof AliyunApiException) || !e.rateLimited) throw e;
          limited = e;
        }
        const normal = this.listRetryDelaysS[Math.min(retries, this.listRetryDelaysS.length - 1)] * 1000;
        const server = this.listRetryAfterMs(limited.retryAfter);
        const pauseMs = Math.max(server > normal ? server : normal, this.listIntervalMs);
        const exhausted = retries >= this.listRetryDelaysS.length || server > 30000;
        if (exhausted) {
          throw new AliyunApiException('阿里云盘读取文件列表过于频繁，请稍后再试', 'TooManyRequests', {
            status: limited.apiStatus,
            retryAfter: limited.retryAfter,
          });
        }
        retries++;
        await sleep(pauseMs);
      }
    });
    this._listTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**wenxi _list（aliyun.dart:744-825）。 */
  async list(parent, { session = null, drive = '', shareId = '', shareToken = '' } = {}) {
    const result = [];
    const ids = new Set();
    const markers = new Set();
    let marker = '';
    for (let page = 0; page < 1000; page++) {
      const shared = shareId !== '';
      const data = await this.listPage(shared ? '/adrive/v2/file/list_by_share' : '/adrive/v3/file/list', {
        ...(shared ? { share_id: shareId } : { drive_id: drive }),
        parent_file_id: parent,
        limit: 200,
        marker,
        all: false,
        fields: '*',
        url_expire_sec: 14400,
        order_by: 'name',
        order_direction: 'ASC',
      }, { session, shareToken });
      const items = Array.isArray(data.items) ? data.items : null;
      requireThat(items && items.every((item) => item && typeof item === 'object' && !Array.isArray(item)), '阿里云盘未返回有效文件列表，请重试');
      let added = 0;
      for (const raw of items) {
        const item = this.fileOf(raw, parent);
        if (!ids.has(item.id)) {
          ids.add(item.id);
          result.push(item);
          added++;
        }
      }
      marker = jStr(data, 'next_marker');
      if (!marker) return result;
      requireThat(added > 0 && !markers.has(marker), '阿里云盘分页重复，请刷新列表重试');
      markers.add(marker);
    }
    throw new AppError('阿里目录项目过多，请分目录打开');
  }

  // ───────── 取链 ─────────

  /**wenxi _download（aliyun.dart:857-946）。 */
  async downloadFile(token, driveId, f) {
    let data = {};
    try {
      data = await this.post('/v2/file/get_download_url', { drive_id: driveId, file_id: f.id, expire_sec: 14400 }, {
        session: token,
        canary: downloadCanary,
        read: true,
      });
    } catch (e) {
      if (
        !(e instanceof AliyunApiException) ||
        ![404, 405, 501].includes(e.apiStatus) ||
        !['', 'InvalidResponse', 'NotFound', 'NotFound.Api', 'NotImplemented'].includes(e.apiCode)
      ) {
        throw e;
      }
    }
    this.validateFile(data, f);
    const sourceSize = jInt(data, 'size');
    const addressOf = (value, detail = false) => {
      for (const key of ['download_url', ...(detail ? [] : ['cdn_url', 'url'])]) {
        const raw = jStr(value, key);
        let uri = null;
        try {
          uri = new URL(raw);
        } catch {
          uri = null;
        }
        if (uri && ['http:', 'https:'].includes(uri.protocol) && uri.hostname && !uri.username && !uri.password && !/[\x00-\x20\x7f]/.test(raw)) {
          return raw;
        }
      }
      return '';
    };
    let url = addressOf(data);
    if (!url) {
      data = await this.post('/v2/file/get', { drive_id: driveId, file_id: f.id, fields: '*', url_expire_sec: 14400 }, {
        session: token,
        canary: downloadCanary,
        read: true,
      });
      url = addressOf(data, true);
    }
    this.validateFile(data, f);
    const size = jInt(data, 'size', sourceSize);
    return {
      url: checkedCloudUrl(url, '阿里未返回原文件下载地址，请确认文件下载权限'),
      fileName: f.name,
      expectedSize: f.size > 0 ? f.size : size,
      checksumType: f.hashType,
      checksumValue: f.hashValue,
      headers: { Referer: downloadReferer, 'User-Agent': userAgent },
      expiresAt: this.now() + 14400 * 1000,
    };
  }

  /**wenxi _download 内的 validate。 */
  validateFile(value, f) {
    requireThat(jStr(value, 'type') !== 'folder', '文件夹不能直接下载');
    requireThat(!jStr(value, 'file_id') || jStr(value, 'file_id') === f.id, '阿里返回的文件标识不一致，请刷新列表后重试');
    const size = jInt(value, 'size');
    requireThat(size <= 0 || f.size <= 0 || size === f.size, '阿里源文件大小已变化，请刷新列表后重试');
  }

  /**wenxi _playback（aliyun.dart:983-1051）：OpenList OAuth 播放路线。 */
  async playbackFile(token, driveId, f) {
    await this.playbackApi.fresh(token);
    let data;
    try {
      data = await this.playbackApi.request(token, 'openFile/getVideoPreviewPlayInfo', {
        drive_id: driveId,
        file_id: f.id,
        category: 'live_transcoding',
        url_expire_sec: '14400',
      });
    } catch (e) {
      if (e instanceof AliyunPlaybackApiException && e.fileUnavailable) throw e;
      if (e instanceof AppError && (e.code === 'network' || e.code === 'timeout' || e.code === 'transient')) {
        return this.playbackOriginal(token, driveId, f);
      }
      if (e instanceof AliyunPlaybackApiException) return this.playbackOriginal(token, driveId, f);
      throw e;
    }
    requireThat(
      (!jStr(data, 'file_id') || jStr(data, 'file_id') === f.id) && (!jStr(data, 'drive_id') || jStr(data, 'drive_id') === driveId),
      '阿里返回的视频标识不一致，请刷新列表后重试',
    );
    const preview = jObj(data, 'video_preview_play_info');
    const tasks = Array.isArray(preview.quick_video_list) ? preview.quick_video_list : (Array.isArray(preview.live_transcoding_task_list) ? preview.live_transcoding_task_list : []);
    const candidates = [];
    for (const task of tasks) {
      const status = jStr(task, 'status').toLowerCase();
      if (status && status !== 'finished') continue;
      try {
        candidates.push([task, checkedCloudUrl(jStr(task, 'url'), '阿里视频播放地址无效')]);
      } catch {
        continue;
      }
    }
    const width = (task) => {
      const w = jInt(task, 'template_width');
      if (w > 0) return w;
      switch (jStr(task, 'template_id').toUpperCase()) {
        case 'LD': return 640;
        case 'SD': return 960;
        case 'HD': return 1280;
        case 'FHD': return 1920;
        case 'QHD': return 2560;
        default: return 0;
      }
    };
    candidates.sort((a, b) => width(b[0]) - width(a[0]));
    if (!candidates.length) return this.playbackOriginal(token, driveId, f);
    return {
      url: candidates[0][1],
      fileName: f.name,
      // HLS 分片与哈希不描述原文件（wenxi 不填 size/hash）
      expectedSize: null,
      checksumType: null,
      checksumValue: null,
      headers: { Referer: downloadReferer, 'User-Agent': userAgent },
      expiresAt: this.now() + 14400 * 1000,
    };
  }

  /**wenxi _playbackOriginal（aliyun.dart:1053-1082）。 */
  async playbackOriginal(token, driveId, f) {
    const data = await this.playbackApi.request(token, 'openFile/getDownloadUrl', { drive_id: driveId, file_id: f.id });
    requireThat(
      (!jStr(data, 'file_id') || jStr(data, 'file_id') === f.id) &&
        (!jStr(data, 'drive_id') || jStr(data, 'drive_id') === driveId) &&
        jStr(data, 'type') !== 'folder',
      '阿里返回的原文件标识不一致，请刷新列表后重试',
    );
    const size = jInt(data, 'size');
    requireThat(size <= 0 || f.size <= 0 || size === f.size, '阿里源文件大小已变化，请刷新列表后重试');
    return {
      url: checkedCloudUrl(jStr(data, 'url'), '阿里开放接口未返回原画播放地址'),
      fileName: f.name,
      expectedSize: f.size > 0 ? f.size : size,
      checksumType: f.hashType,
      checksumValue: f.hashValue,
      headers: { Referer: downloadReferer, 'User-Agent': userAgent },
      expiresAt: null,
    };
  }

  /**wenxi _waitTask（aliyun.dart:1143-1166）。 */
  async waitTask(data, token) {
    const id = jStr(data, 'async_task_id');
    if (!id) return;
    for (let attempt = 0; attempt < 80; attempt++) {
      const result = await this.post('/v2/async_task/get', { async_task_id: id }, { session: token, read: true });
      const state = jStr(result, 'state').toLowerCase();
      if (state === 'succeed' || state === 'success') return;
      requireThat(!['failed', 'fail', 'cancelled'].includes(state), ifEmpty(jStr(result, 'message'), '阿里文件操作失败'));
      requireThat(['running', 'pending', 'waiting'].includes(state), '阿里返回的任务状态无效，请刷新列表确认');
      await sleep(this.taskDelayMs);
    }
    throw new AppError('阿里操作仍在处理中，请稍后刷新列表确认结果');
  }

  /**wenxi _batch（aliyun.dart:1168-1213）。 */
  async batch(path, bodies, token, { shareToken = '' } = {}) {
    const result = [];
    for (let offset = 0; offset < bodies.length; offset += 100) {
      const chunk = bodies.slice(offset, offset + 100);
      const data = await this.post('/adrive/v4/batch', {
        resource: 'file',
        requests: chunk.map((body, i) => ({
          id: String(offset + i),
          method: 'POST',
          url: path,
          headers: { 'Content-Type': 'application/json' },
          body,
        })),
      }, { session: token, shareToken });
      const replies = Array.isArray(data.responses) ? data.responses : [];
      requireThat(
        replies.length === chunk.length && chunk.every((_, i) => replies.some((r) => jStr(r, 'id') === String(offset + i))),
        '阿里未返回完整操作结果，请刷新列表确认',
      );
      for (const reply of replies) {
        const body = this.checked(new http.HttpResult(jInt(reply, 'status'), ''), jObj(reply, 'body'));
        await this.waitTask(body, token);
        result.push(body);
      }
    }
    return result;
  }

  /**wenxi _mkdir（aliyun.dart:1215-1240）。 */
  async mkdir(token, driveId, parent, name) {
    cloudFileName(name);
    const data = await this.post('/adrive/v2/file/createWithFolders', {
      drive_id: driveId,
      parent_file_id: parent,
      name,
      type: 'folder',
      check_name_mode: 'refuse',
    }, { session: token });
    requireThat(jStr(data, 'file_id') && jStr(data, 'type') !== 'file' && !jBool(data, 'exist'), '阿里未创建新文件夹，请检查同名项目');
    return this.fileOf({ ...data, name: ifEmpty(jStr(data, 'name'), name), type: 'folder' }, parent);
  }

  /**wenxi _save（aliyun.dart:1479-1502）。 */
  async save(browse, files, driveId, parent, token) {
    const shareToken = await this.shareTokenOf(browse);
    return this.batch('/file/copy', files.map((f) => ({
      share_id: jStr(browse.metadata, 'shareId'),
      file_id: f.id,
      to_drive_id: driveId,
      to_parent_file_id: parent,
      auto_rename: true,
    })), token, { shareToken });
  }

  /**wenxi deleteTemporaryFolder（aliyun.dart:1402-1444）。 */
  async deleteTemporaryFolder(args) {
    const { driveId, folderId, name, credential } = args ?? {};
    requireThat(
      jStr(args, 'folderId') && jStr(args, 'folderId') !== 'root' && TEMP_NAME_RE.test(String(name ?? '')),
      '临时目录标识无效',
    );
    const token = await this.sessionOf(credential);
    requireThat(this.spaces(token).some((space) => space.id === driveId), '阿里存储空间不属于当前账号，请重新打开网盘');
    try {
      const folder = await this.post('/v2/file/get', { drive_id: driveId, file_id: folderId }, { session: token, read: true });
      requireThat(
        jStr(folder, 'file_id') === folderId && jStr(folder, 'type') === 'folder' && jStr(folder, 'name') === name && jStr(folder, 'parent_file_id') === 'root',
        '临时目录已被修改，已保留目录，请在网盘中确认',
      );
      await this.waitTask(await this.post('/v2/recyclebin/trash', { drive_id: driveId, file_id: folderId }, { session: token }), token);
    } catch (e) {
      if (!(e instanceof AliyunApiException) || !['NotFound.FileId', 'ForbiddenFileInTheRecycleBin'].includes(e.apiCode)) {
        throw e;
      }
    }
  }

  /**wenxi _shareSource（aliyun.dart:1596-1713）：分享取链必须转存。 */
  async shareSource(browse, file, token, { forPlayback = false } = {}) {
    let driveId;
    if (forPlayback) {
      driveId = await this.playbackApi.resourceDrive(token);
    } else {
      await this.driveInfo(token);
      driveId = this.spaces(token)[0].id;
    }
    const name = `${TEMP_PREFIX}${newId()}`;
    const folder = forPlayback
      ? await this.playbackFolder(token, driveId, name)
      : await this.mkdir(token, driveId, 'root', name);
    const cleanup = {
      drive: 'aliyun',
      args: { driveId, folderId: folder.id, name, credential: { ...token.credential } },
    };
    // 先登记清理，再转存（wenxi DownloadCleanup 语义）。登记放进 try——
    // wenxi aliyun.dart:1627-1631 登记失败时 catch 里立即 trash 删临时目录再抛，
    // 不在 try 内会把已建目录泄漏在网盘里
    let cleanupToken = null;
    try {
      cleanupToken = this.stageCleanup(cleanup) ?? null;
      let saved;
      if (!forPlayback) {
        saved = await this.save(browse, [file], driveId, folder.id, token);
      } else {
        const shareToken = await this.shareTokenOf(browse);
        const copy = await this.post('/adrive/v2/file/copy', {
          share_id: ifEmpty(jStr(browse.metadata, 'shareId'), jStr(browse.sourceLink, 'shareId')),
          file_id: file.id,
          auto_rename: true,
          to_parent_file_id: folder.id,
          to_drive_id: driveId,
        }, { session: token, signed: false, shareToken });
        requireThat(jStr(copy, 'file_id'), '阿里未返回转存后的视频标识，请稍后重试');
        await this.waitTask(copy, token);
        saved = [copy];
      }
      const savedId = jStr(saved[0], 'file_id');
      // 转存回执可能先于列表可见：轮询确认（wenxi 30 次 × taskDelay）
      let copied = null;
      for (let attempt = 0; attempt < 30; attempt++) {
        const entries = forPlayback
          ? await this.playbackFiles(token, driveId, folder.id)
          : await this.list(folder.id, { session: token, drive: driveId });
        const matches = entries.filter((f) => !f.isDirectory && (savedId ? f.id === savedId : f.name === file.name));
        requireThat(matches.length <= 1, '阿里临时目录出现同名文件，无法确定下载目标');
        if (matches.length) {
          const found = matches[0];
          requireThat(file.size <= 0 || found.size === file.size, '阿里转存文件大小不一致');
          requireThat(
            !file.hashValue || !found.hashValue || file.hashType !== found.hashType || file.hashValue.toLowerCase() === found.hashValue.toLowerCase(),
            '阿里转存文件校验信息不一致',
          );
          copied = found;
          break;
        }
        await sleep(this.taskDelayMs);
      }
      requireThat(copied, '阿里转存已提交，目标文件暂不可见，请稍后重试');
      const spec = await (forPlayback ? this.playbackFile(token, driveId, copied) : this.downloadFile(token, driveId, copied));
      return { ...spec, fileName: file.name, cleanupToken };
    } catch (e) {
      const args = cleanup.args;
      if (cleanupToken) {
        try {
          await this.runCleanupDeps(cleanup);
        } catch {
          /* 已登记的清理会在后续安全时机重试 */
        }
      } else {
        try {
          await this.post('/v2/recyclebin/trash', { drive_id: driveId, file_id: folder.id }, { session: token });
        } catch {
          /* 调用方可凭登记记录重试清理 */
        }
      }
      throw e;
    }
  }

  /**wenxi _playbackResourceDrive（aliyun.dart:1084-1099）。 */
  async playbackDrive(token) {
    const data = await this.playbackApi.request(token, 'user/getDriveInfo', {});
    requireThat(
      !jStr(data, 'user_id') || !token.field('userId') || jStr(data, 'user_id') === token.field('userId'),
      '阿里开放授权账号不一致，请重新登录',
    );
    const drive = jStr(data, 'resource_drive_id');
    requireThat(drive, '阿里开放接口未返回资源库，无法转存分享视频');
    await this.sessions.update(token, {
      resourceDriveId: drive,
      ...(jStr(data, 'backup_drive_id') ? { backupDriveId: jStr(data, 'backup_drive_id') } : {}),
    });
    return drive;
  }

  /**wenxi _playbackFolder（aliyun.dart:1101-1124）。 */
  async playbackFolder(token, driveId, name) {
    const data = await this.playbackApi.request(token, 'openFile/create', {
      drive_id: driveId,
      parent_file_id: 'root',
      name,
      type: 'folder',
      check_name_mode: 'refuse',
    }, { read: false });
    requireThat(
      jStr(data, 'file_id') && jStr(data, 'type') !== 'file' && !jBool(data, 'exist'),
      '阿里未创建新的播放临时目录，请稍后重试',
    );
    return this.fileOf({ ...data, name: ifEmpty(jStr(data, 'name'), name), type: 'folder' }, 'root');
  }

  /**wenxi _playbackFiles（aliyun.dart:1126-1141）。 */
  async playbackFiles(token, driveId, parent) {
    const data = await this.playbackApi.request(token, 'openFile/list', {
      drive_id: driveId,
      parent_file_id: parent,
      limit: 100,
    });
    requireThat(Array.isArray(data.items) && !jStr(data, 'next_marker'), '阿里播放临时目录返回异常，请稍后重试');
    return data.items.map((item) => this.fileOf(item, parent));
  }

  /**wenxi download / playback 入口（aliyun.dart:948-981）；session 可由调用方预开以回收 authPatch。 */
  async download(browse, file, credential, session = null) {
    requireThat(!AliyunProtocol.isFastTransfer(browse), '快传文件需先转存到网盘，再选择文件下载');
    requireThat(file.id && !file.isDirectory, '请选择要下载的文件');
    if (credential == null) throw new LoginRequired('阿里分享下载需要先登录阿里云盘');
    const token = session ?? (await this.sessionOf(credential));
    if (browse.mode === 'share') return this.shareSource(browse, file, token, { forPlayback: false });
    return this.downloadFile(token, this.driveOf(browse, token), file);
  }

  async playback(browse, file, credential, session = null) {
    requireThat(!AliyunProtocol.isFastTransfer(browse), '快传文件需先转存到网盘，再选择文件播放');
    if (!isVideo(file.name)) return this.download(browse, file, credential, session);
    requireThat(file.id && !file.isDirectory, '请选择要播放的视频');
    if (credential == null) throw new LoginRequired('阿里视频播放需要先登录阿里云盘');
    const token = session ?? (await this.sessionOf(credential));
    if (browse.mode === 'share') return this.shareSource(browse, file, token, { forPlayback: true });
    return this.playbackFile(token, this.driveOf(browse, token), file);
  }

  /**wenxi 个人盘浏览会话（aliyun.dart:485-491）：默认取第一个空间。 */
  async openPersonal(credential) {
    const token = await this.sessionOf(credential);
    const space = this.spaces(token)[0];
    return {
      mode: 'personal',
      rootId: 'root',
      title: `阿里云盘 · ${space.name}`,
      metadata: { driveId: space.id, driveName: space.name },
    };
  }

  static isFastTransfer(browse) {
    return browse?.mode === 'share' && jStr(browse.metadata, 'aliyunShareType') === 'fastTransfer';
  }

  /** 登录完成时把选中的池内 UA 绑进凭据（对应 CloudBrowserUa.bindCredential）。 */
  bindUserAgent(credential) {
    const bound = this.cloudUa.bindCredential('aliyun', credential ?? {});
    return bound.browserUserAgent ? { browserUserAgent: bound.browserUserAgent } : {};
  }

  /** 本次操作选中的 UA 与凭据不一致时回填（无状态化：wenxi 存 store，这里回 authPatch）。 */
  userAgentPatch(credential) {
    if (this._lastUserAgent && this._lastUserAgent !== credential?.browserUserAgent) {
      return { browserUserAgent: this._lastUserAgent };
    }
    return {};
  }
}

/** wenxi aliyun_playback.dart 的 AliyunPlaybackApi（OpenList OAuth 播放路线，用户已拍板保留）。 */
class AliyunPlaybackApi {
  /** @param {AliyunProtocol} owner @param {string} userAgent */
  constructor(owner, userAgent) {
    this.owner = owner;
    this.userAgent = userAgent;
    this.api = 'https://open.aliyundrive.com/adrive/v1.0';
    this.oauth = 'https://api.oplist.org/alicloud';
    this.callback = `${this.oauth}/callback`;
    this.scope = 'user:base,file:all:read,file:all:write';
    this.referer = 'https://www.aliyundrive.com/';
    this._authorizationTail = Promise.resolve();
  }

  get sessions() {
    return this.owner.sessions;
  }

  /**wenxi _fresh。 */
  isFresh(session) {
    const valid = require('../core/web_tokens').validToken;
    return (
      valid(session.field('openAccessToken')) &&
      (!session.field('openUserId') || !session.field('userId') || session.field('openUserId') === session.field('userId')) &&
      (tryInt(session.field('openExpiresAt')) ?? 0) > this.sessions.now + 120000
    );
  }

  async fresh(session, { rejectedAccess = null } = {}) {
    const usable = () =>
      this.isFresh(session) && (rejectedAccess == null || (session.field('openAccessToken') !== rejectedAccess && session.field('openAccessToken')));
    if (usable()) return;
    const tail = this._authorizationTail;
    const run = AliyunProtocol.gate(tail, async () => {
      if (usable()) return;
      await this.authorize(session);
    });
    this._authorizationTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /**wenxi _json（aliyun_playback.dart:75-87）。 */
  json(response, service) {
    requireThat(response.body.length <= 512 * 1024, `${service}响应过大，请稍后重试`);
    try {
      return response.json;
    } catch (e) {
      if (response.status === 401) return {};
      throw new AliyunPlaybackApiException(`${service}返回异常（HTTP ${response.status}）`, 'InvalidResponse', { status: response.status });
    }
  }

  authExpired(response, data) {
    return (
      response.status === 401 ||
      new Set(['AccessTokenInvalid', 'AccessTokenExpired', 'InvalidAccessToken', 'InvalidParameter.AccessToken', 'InvalidToken']).has(
        jStr(data, 'code'),
      )
    );
  }

  /**wenxi _checked（aliyun_playback.dart:99-124）。 */
  checked(response, data, service) {
    const code = jStr(data, 'code');
    if (response.successful && (!code || code === '0') && data.success !== false) {
      return data;
    }
    const safeCode = /^[A-Za-z0-9._-]{1,80}$/.test(code) ? code : '';
    const messages = {
      'NotFound.FileId': '阿里云盘文件已移动或删除',
      'NotFound.DriveId': '当前阿里存储空间不可访问，请重新打开文件列表',
      ForbiddenFileInTheRecycleBin: '文件已在回收站中',
      'QuotaExhausted.Drive': '阿里云盘空间不足',
      TooManyRequests: `${service}请求过于频繁，请稍后重试`,
    };
    throw new AliyunPlaybackApiException(messages[safeCode] ?? `${service}请求失败（HTTP ${response.status}）`, safeCode, {
      status: response.status,
    });
  }

  /**wenxi _callbackUri（Dart Uri.port 对缺省端口回 443；Node URL 回空串；query 由调用方单独校验）。 */
  callbackUri(value) {
    if (!value || value.length > 8192 || /[\x00-\x20\x7f]/.test(value)) return null;
    let uri = null;
    try {
      uri = new URL(value);
    } catch {
      return null;
    }
    return uri.protocol === 'https:' && uri.hostname === 'api.oplist.org' && (!uri.port || uri.port === '443') && !uri.username && !uri.password && uri.pathname === '/alicloud/callback' && !uri.hash ? uri : null;
  }

  async send(method, url, { headers, body, read }) {
    const out = await this.owner.send(method, url, {
      headers,
      body,
      contentType: body === undefined ? undefined : 'application/json; charset=utf-8',
      followRedirects: false,
      credential: null,
      read: read === true,
    });
    return out.response;
  }

  /**wenxi _authorize（aliyun_playback.dart:142-299）。 */
  async authorize(session) {
    await this.sessions.fresh(session, (s) => this.owner.renew(s));
    const bootstrap = await this.send('GET', query(`${this.oauth}/requests`, {
      driver: 'alicloud',
      driver_txt: 'alicloud_go',
      server_use: 'true',
    }), { headers: { 'User-Agent': this.userAgent }, read: true });
    const configuration = this.checked(bootstrap, this.json(bootstrap, 'OpenList 授权服务'), 'OpenList 授权服务');
    const address = jStr(configuration, 'text');
    let authorization = null;
    try {
      authorization = new URL(address);
    } catch {
      authorization = null;
    }
    requireThat(
      address.length <= 8192 && !/[\x00-\x20\x7f]/.test(address) && authorization && authorization.protocol === 'https:' &&
        ['openapi.aliyundrive.com', 'open.aliyundrive.com'].includes(authorization.hostname) && (!authorization.port || authorization.port === '443') &&
        !authorization.username && !authorization.password && authorization.pathname === '/oauth/authorize' && !authorization.hash,
      'OpenList 未返回有效的阿里授权地址，请稍后重试',
    );
    const client = authorization.searchParams.get('client_id') ?? '';
    const redirect = this.callbackUri(authorization.searchParams.get('redirect_uri') ?? '');
    const state = authorization.searchParams.get('state') ?? '';
    requireThat(
      /^[A-Za-z0-9._-]{1,256}$/.test(client) && redirect && !redirect.search && state.length <= 2048 && !/[\x00-\x1f\x7f]/.test(state),
      'OpenList 返回的阿里授权参数无效，请稍后重试',
    );

    let code = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      const access = session.access;
      const response = await this.send('POST', query('https://open.aliyundrive.com/oauth/users/authorize', {
        client_id: client,
        redirect_uri: this.callback,
        scope: this.scope,
        ...(state ? { state } : {}),
        response_type: 'code',
      }), {
        body: JSON.stringify({ authorize: 1, scope: this.scope }),
        headers: { Authorization: `Bearer ${access}`, 'User-Agent': this.userAgent, Referer: this.referer },
      });
      const data = this.json(response, '阿里开放授权');
      if (this.authExpired(response, data)) {
        if (attempt === 0 && session.refresh) {
          await this.sessions.fresh(session, (s) => this.owner.renew(s), { force: true, rejectedAccess: access });
          continue;
        }
        throw new LoginRequired('阿里云盘登录已过期，请重新网页登录');
      }
      this.checked(response, data, '阿里开放授权');
      const returned = this.callbackUri(jStr(data, 'redirectUri'));
      requireThat(returned && (!state || returned.searchParams.get('state') === state), '阿里未返回有效的开放授权结果，请稍后重试');
      code = returned.searchParams.get('code') ?? '';
      requireThat(/^[A-Za-z0-9._~-]{1,512}$/.test(code), '阿里未返回开放授权码，请稍后重试');
      break;
    }

    // 授权码一次性：换票走 GET + 手工读 location（wenxi mutationRequest）
    const exchange = await this.send('GET', query(this.callback, { code }), {
      headers: { Cookie: 'server_use=true; driver_txt=alicloud_go', 'User-Agent': this.userAgent },
    });
    const location = exchange.header('location');
    requireThat([301, 302, 303, 307, 308].includes(exchange.status) && location.length <= 96 * 1024, 'OpenList 授权换取失败，请稍后重试');
    let tokens;
    try {
      const fragment = new URL(location).hash.slice(1);
      requireThat(fragment && fragment.length <= 64 * 1024, '授权结果无效');
      const decoded = JSON.parse(Buffer.from(fragment, 'base64').toString('utf8'));
      requireThat(decoded && typeof decoded === 'object' && !Array.isArray(decoded), '授权结果无效');
      tokens = decoded;
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError('OpenList 未返回有效的阿里开放凭据，请稍后重试');
    }
    const access = jStr(tokens, 'access_token');
    const refresh = jStr(tokens, 'refresh_token');
    const type = ifEmpty(jStr(tokens, 'token_type'), 'Bearer');
    const valid = require('../core/web_tokens').validToken;
    requireThat(valid(access) && (!refresh || valid(refresh)) && type.toLowerCase() === 'bearer', 'OpenList 返回的阿里开放凭据无效，请稍后重试');
    const userId = jStr(tokens, 'user_id');
    requireThat(!userId || !session.field('userId') || userId === session.field('userId'), '阿里开放授权账号不一致，请重新登录');
    let expires = require('../core/web_tokens').epochMilliseconds(jStr(tokens, 'expire_time'));
    if (!expires) {
      const seconds = jInt(tokens, 'expires_in', 7200);
      expires = this.sessions.now + seconds * 1000;
    }
    requireThat(expires > this.sessions.now + 120000, '阿里开放授权已过期，请重新播放');
    await this.sessions.update(session, {
      openAccessToken: access,
      openRefreshToken: refresh,
      openTokenType: 'Bearer',
      openExpiresAt: String(expires),
      openUserId: userId,
    });
  }

  /**wenxi request（aliyun_playback.dart:301-344）。 */
  async request(session, path, body, { read = true } = {}) {
    await this.fresh(session);
    let renewed = false;
    let throttled = 0;
    for (;;) {
      const access = session.field('openAccessToken');
      const send = () =>
        this.send('POST', `${this.api}/${path}`, {
          body: JSON.stringify(body),
          headers: { Authorization: `Bearer ${access}`, 'User-Agent': this.userAgent, Referer: this.referer },
          read,
        });
      const response = await (read ? guarded(send) : send());
      // wenxi aliyun_playback.dart:324-331：无外层重试预算时，read 请求 429
      // 等 1s 重试至多 3 次（限频自愈，转码接口限频是阿里常见态）
      if (read && !inRetryScope() && response.status === 429 && throttled < 3) {
        throttled += 1;
        await sleep(1000);
        continue;
      }
      const data = this.json(response, '阿里开放接口');
      if (this.authExpired(response, data)) {
        if (!renewed) {
          renewed = true;
          await this.fresh(session, { rejectedAccess: access });
          continue;
        }
        throw new AppError('阿里开放授权暂不可用，请稍后重新播放');
      }
      return this.checked(response, data, '阿里开放接口');
    }
  }

  /**wenxi _playbackResourceDrive 的开放接口部分在协议层（见 playbackDrive）。 */
  resourceDrive(token) {
    return this.owner.playbackDrive(token);
  }
}

module.exports = {
  AliyunProtocol,
  AliyunApiException,
  AliyunPlaybackApiException,
  parseShareLink,
  deviceSign,
  SIGNATURE_APP_ID,
  API,
  WEB,
  downloadCanary,
  downloadReferer,
  userAgent,
  FAST_TRANSFER_CANARY,
  TEMP_NAME_RE,
  isVideo,
};
