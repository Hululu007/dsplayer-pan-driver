'use strict';
// 中国联通云盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/wopan.dart        WopanProtocol + WopanConnector（协议/分享/取链）
//   lib/data/providers/wopan_login.dart  WopanSmsLogin（官方 H5 短信端点，不开网页）
//   lib/domain/auth.dart                 WebLoginTarget.targets[wopan] + WebTokens.fields
//   lib/domain/cloud_file_time.dart      personalCloudDate（文件时间归一）
//   lib/data/resource_link_probe.dart    _wopan（分享有效性检测，匿名）
// 无状态化（唯一偏差）：CredentialStore 换成「壳带 auth、回 authPatch」；请求地址、
// 头、AES/签名、判据、错误文案原样保留。未移植：上传/删除/移动/重命名/家庭空间。

const { randomInt } = require('node:crypto');
const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, objects, ifEmpty } = require('../core/json');
const http = require('../core/http');
const { guarded, ReadRetryScope } = require('../core/retry');
const { TokenSessions, checkedCloudUrl } = require('../core/token_session');
const webTokens = require('../core/web_tokens');
const { CloudBrowserUa } = require('../core/ua_pool');
const probe = require('../core/probe');
const { md5, aesCbc } = require('../core/crypto');
const { parts, pathId, queryId } = require('../core/links');

const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const PROTOCOL = {
  origin: 'https://panservice.mail.wo.cn',
  clientId: '1001000021',
  clientSecret: 'XFmi9GS2hzk98jGX',
  webClientId: '1001000035',
  webClientSecret: 'iELf0UL07o6I8eRK',
  iv: 'wNSOYIB1k1DjY5lA',
};

/** 网页登录后读取 token 的注入脚本（WebLoginTarget.readStorageScript 的 wopan 分支原样移植）。 */
const READ_STORAGE_SCRIPT = `(() => {
  for (const name of ['sessionStorage', 'localStorage']) {
    try {
      const store = window[name];
      const read = key => {
        const raw = store.getItem(key) || '';
        try { return JSON.parse(raw); } catch (_) { return raw; }
      };
      const token = read('token');
      const object = token && typeof token === 'object' ? (token.data || token) : {};
      const access_token = object.access_token || object.accessToken ||
        read('access_token') || read('accessToken') || (typeof token === 'string' ? token : '');
      const refresh_token = object.refresh_token || object.refreshToken ||
        read('refreshToken') || read('refresh_token');
      if (typeof refresh_token === 'string' && refresh_token) {
        return JSON.stringify({access_token, refresh_token});
      }
    } catch (_) {}
  }
  return '';
})()`;

const DOWNLOAD_HEADERS = {
  'User-Agent': DESKTOP_UA,
  Referer: 'https://pan.wo.cn/',
};

const clientFor = (credential) =>
  String(credential?.clientId ?? '') === PROTOCOL.webClientId ? PROTOCOL.webClientId : PROTOCOL.clientId;

const secretFor = (client) => (client === PROTOCOL.webClientId ? PROTOCOL.webClientSecret : PROTOCOL.clientSecret);

function aesKey(channel, access, client) {
  if (channel === 'api-user') return secretFor(client);
  requireThat(String(access).length >= 16, '联通云盘访问令牌无效，请重新登录');
  return String(access).substring(0, 16);
}

/** 业务参数加密：AES-128-CBC + 固定 IV，base64（wopan.dart:57-69）。 */
function encryptParam(data, channel, access, client = PROTOCOL.clientId) {
  return Buffer.from(
    aesCbc(true, Buffer.from(JSON.stringify(data), 'utf8'), Buffer.from(aesKey(channel, access, client), 'utf8'), Buffer.from(PROTOCOL.iv, 'utf8')),
  ).toString('base64');
}

/** 响应解密：Map/List 原样；字符串 base64 + AES-CBC + JSON（wopan.dart:71-94）。 */
function decodeValue(data, channel, access, client = PROTOCOL.clientId) {
  if (data && typeof data === 'object') return data;
  requireThat(typeof data === 'string' && data.length > 0, '联通云盘返回的数据为空');
  try {
    const plain = Buffer.from(
      aesCbc(false, Buffer.from(data, 'base64'), Buffer.from(aesKey(channel, access, client), 'utf8'), Buffer.from(PROTOCOL.iv, 'utf8')),
    ).toString('utf8');
    const value = JSON.parse(plain);
    requireThat(value && typeof value === 'object', '联通云盘响应格式错误');
    return value;
  } catch (e) {
    if (e instanceof AppError) throw e;
    throw new AppError('联通云盘响应解密失败，请刷新或重新登录');
  }
}

const decodeData = (data, channel, access, client) => {
  const value = decodeValue(data, channel, access, client);
  requireThat(!Array.isArray(value) && typeof value === 'object', '联通云盘响应格式错误');
  return value;
};

/** dispatcher 协议头：sign = md5(key+resTime+reqSeq+channel)（wopan.dart:107-122）。 */
function protocolHeader(channel, key, milliseconds, sequence) {
  return {
    key,
    resTime: milliseconds,
    reqSeq: sequence,
    channel,
    sign: md5(`${key}${milliseconds}${sequence}${channel}`),
    version: '',
  };
}

/** H5 客户端请求头组（wopan.dart:30-49）。 */
function webHeaders(milliseconds, access = '') {
  return {
    'User-Agent': DESKTOP_UA,
    Origin: PROTOCOL.origin,
    Referer: `${PROTOCOL.origin}/h5/wocloud_ai/login`,
    'X-PATH': '/h5/wocloud_ai/login',
    'X-CM-SERVICE': 'PHONE',
    'Client-Id': PROTOCOL.webClientId,
    'X-YP-Client-Id': PROTOCOL.webClientId,
    clientId: PROTOCOL.webClientId,
    'source-type': 'woapi',
    'X-YP-Open-Version': 'v1.0',
    requestTime: `${milliseconds}`,
    ...(access ? { Accesstoken: access, 'X-YP-Access-Token': access } : {}),
  };
}

// ───────── 文件时间归一（cloud_file_time.dart 的数字分支，personalCloudDate 只喂纯数字） ─────────

function cloudNumericDate(raw) {
  const compact = /^(\d{4})(\d{2})(\d{2})(?:(\d{2})(\d{2})(\d{2}))?$/.exec(raw);
  if (compact) {
    const [y, m, d, hh = 0, mm = 0, ss = 0] = compact.slice(1).map((v) => (v === undefined ? 0 : parseInt(v, 10)));
    if (y < 1970 || y > 9999) return null;
    const date = new Date(y, m - 1, d, hh, mm, ss);
    return date.getFullYear() === y && date.getMonth() === m - 1 && date.getDate() === d ? date : null;
  }
  const numeric = /^(-?\d+)(?:\.(\d+))?$/.exec(raw);
  if (numeric && !raw.startsWith('-')) {
    const whole = parseInt(numeric[1], 10);
    if (Number.isNaN(whole)) return null;
    const scale = whole < 100000000000 ? 1000000 : whole >= 100000000000000 ? 1 : 1000;
    const maximum = 253402214400000000;
    if (whole > Math.trunc(maximum / scale)) return null;
    const digits = scale === 1 ? '' : (numeric[2] ?? '').padEnd(scale === 1000000 ? 6 : 3, '0').slice(0, scale === 1000000 ? 6 : 3);
    const microseconds = whole * scale + (digits ? parseInt(digits, 10) : 0);
    if (microseconds <= 0 || microseconds > maximum) return null;
    return new Date(microseconds / 1000);
  }
  return null;
}

const two = (v) => String(v).padStart(2, '0');

/** wopan.dart:281 的 personalCloudDate：纯数字 → 本地「YYYY-MM-DD[ HH:MM:SS]」，其余原样。 */
function personalCloudDate(value) {
  const raw = String(value ?? '').trim();
  if (!/^\d+(\.\d+)?$/.test(raw)) return value;
  const date = cloudNumericDate(raw);
  if (date === null) return value;
  if (raw.length === 8) return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}`;
  return (
    `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} ` +
    `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`
  );
}

/** 新旧凭据的差异（只回变化的键）。 */
function changedKeys(before, after) {
  const patch = {};
  for (const [k, v] of Object.entries(after ?? {})) {
    if (before?.[k] !== v) patch[k] = v;
  }
  return patch;
}

class WopanDriver {
  /**
   * @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function,
   *          pool?: object, browser?: CloudBrowserUa}} [deps]
   */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.browser = deps.browser ?? new CloudBrowserUa(deps.pool);
    this.sessions = new TokenSessions({ key: 'wopan', shortName: '联通' }, { now: this.now });
  }

  meta() {
    return {
      id: 'wopan',
      label: '中国联通云盘',
      version: '0.1.0',
      loginModes: ['web', 'sms', 'token'],
      supportsShare: true,
      // 根目录游客可解析；子目录与下载需要登录
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/wopan.dart',
          'lib/data/providers/wopan_login.dart',
          'lib/domain/auth.dart（WebLoginTarget/LinkParser 的 wopan 分支）',
          'lib/domain/cloud_file_time.dart（personalCloudDate）',
          'lib/data/resource_link_probe.dart（_wopan）',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[wopan]）：壳采集 localStorage 里的 token。 */
  webLogin() {
    return {
      url: `${PROTOCOL.origin}/h5/wocloud_ai/login`,
      allowedHosts: ['panservice.mail.wo.cn', 'pan.wo.cn'],
      capture: 'script',
      script: READ_STORAGE_SCRIPT,
      scriptIntervalMs: 500,
      storageOrigins: [`${PROTOCOL.origin}`, 'https://pan.wo.cn'],
      cookieDomains: [`${PROTOCOL.origin}`, 'https://pan.wo.cn'],
      userAgent: DESKTOP_UA,
      desktopMode: true,
      clearCookieDomains: [],
    };
  }

  // ───────── 凭据（auth.dart 的 WebTokens wopan 分支） ─────────

  /**
   * 直填凭据 → 凭据字段（primary = refreshToken）。core 的 WebTokens.fields 只认 JSON
   * 形态；wenxi（web_tokens.dart:74-88）还接受裸 refresh_token —— 补上该分支。
   */
  fieldsFrom(raw) {
    const value = String(raw ?? '').trim();
    const fields = webTokens.fields('wopan', value);
    if (Object.keys(fields).length) return fields;
    const bare = value.replace(/^Bearer\s+/i, '').trim();
    if (bare && !/^["{[]/.test(bare)) {
      return webTokens.fields('wopan', JSON.stringify({ refresh_token: bare }));
    }
    return {};
  }

  plausible(raw) {
    return Object.keys(this.fieldsFrom(raw)).length > 0;
  }

  normalize(raw) {
    const fields = this.fieldsFrom(raw);
    requireThat(Object.keys(fields).length > 0, '请粘贴联通云盘的 refresh_token，或包含 access_token、refresh_token 的 JSON');
    return fields.primary;
  }

  // ───────── 分享链接 ─────────

  /** auth.dart:573-577：surl / shareId query，或 /s/ 路径段。 */
  shareId(url) {
    let uri;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    if (!['pan.wo.cn', 'panservice.mail.wo.cn'].some((h) => host === h || host.endsWith(`.${h}`))) return null;
    return queryId(url, 'surl') ?? queryId(url, 'shareId') ?? pathId(url, '/s/([A-Za-z0-9_-]+)') ?? null;
  }

  /** LinkParser._embeddedCode 的 wopan 分支：query/片段里的提取码。 */
  passcodeFromUrl(url) {
    const codeKeys = ['pwd', 'pass', 'passcode', 'password'];
    const mapCode = (value) => {
      let v = String(value ?? '').trim().replace(/[\s\u3000\u00a0]+/g, '');
      if (v.length > 4) v = v.slice(0, 4);
      return v && !['http', 'https'].includes(v.toLowerCase()) && v.length === 4 ? v : null;
    };
    for (const part of parts(url)) {
      const params = new URLSearchParams(part.search.replace(/^\?/, ''));
      for (const key of codeKeys) {
        const value = params.get(key);
        if (value !== null) {
          const code = mapCode(value);
          if (code) return code;
        }
      }
      const fragment = part.hash.slice(1);
      const qi = fragment.indexOf('?');
      if (qi >= 0) {
        const fragmentParams = new URLSearchParams(fragment.slice(qi + 1));
        for (const key of codeKeys) {
          const value = fragmentParams.get(key);
          if (value !== null) {
            const code = mapCode(value);
            if (code) return code;
          }
        }
      }
    }
    // legacy 键：wopan 只认 sharecode / accesscode
    for (const part of parts(url)) {
      for (const source of [part.search.replace(/^\?/, ''), part.hash.slice(1).replace(/^[^?]*\??/, '')]) {
        for (const field of source.split('&')) {
          const split = field.indexOf('=');
          if (split <= 0) continue;
          const key = field.slice(0, split).toLowerCase();
          if (key !== 'sharecode' && key !== 'accesscode') continue;
          const value = field.slice(split + 1);
          if (/^[A-Za-z0-9]{1,12}$/.test(value) && !['http', 'https'].includes(value.toLowerCase())) return value;
        }
      }
    }
    return '';
  }

  /**
   * 短链跟随 ≤6 跳取 shareid|surl（wopan.dart:132-203）。
   * @param {{url: string, passcode?: string}} link
   */
  async shareLocation(link) {
    let uri = new URL(link.url);
    let passcode = link.passcode ?? '';
    const visited = new Set();
    const httpsUri = (u) => {
      const next = new URL(u.toString());
      next.protocol = 'https:';
      next.port = '';
      return next;
    };
    for (let hop = 0; hop < 6; hop++) {
      const scheme = uri.protocol.replace(':', '');
      requireThat(
        ['http', 'https'].includes(scheme) &&
          ['pan.wo.cn', 'panservice.mail.wo.cn'].includes(uri.hostname) &&
          !uri.username &&
          !uri.password &&
          (!uri.port || Number(uri.port) === (scheme === 'https' ? 443 : 80)),
        '联通分享跳转到了非官方地址，已停止解析',
      );
      if (scheme === 'http') uri = httpsUri(uri);
      if (uri.hostname === 'pan.wo.cn' && /^\/s\/[A-Za-z0-9_-]+\/?$/.test(uri.pathname)) {
        uri = httpsUri(uri);
        uri.hostname = 'panservice.mail.wo.cn';
      }
      const params = new Map();
      for (const [k, v] of new URLSearchParams(uri.search.replace(/^\?/, ''))) params.set(k.toLowerCase(), v);
      const fragment = uri.hash.slice(1);
      const fragmentText = fragment.startsWith('/') || fragment.startsWith('?') ? fragment : `?${fragment}`;
      if (!/^\/\/[^/]/.test(fragmentText)) {
        const qi = fragmentText.indexOf('?');
        if (qi >= 0) {
          for (const [k, v] of new URLSearchParams(fragmentText.slice(qi + 1))) params.set(k.toLowerCase(), v);
        }
      }
      if (!passcode) passcode = params.get('sharecode') ?? '';
      const shareId = params.get('shareid') ?? params.get('surl') ?? '';
      if (shareId) {
        requireThat(/^[A-Za-z0-9_-]{1,200}$/.test(shareId), '联通分享标识无效');
        const clientId = params.get('clientid') ?? PROTOCOL.clientId;
        return {
          shareId,
          passcode,
          clientId: /^\d{10}$/.test(clientId) ? clientId : PROTOCOL.clientId,
        };
      }
      requireThat(!visited.has(uri.toString()), '联通分享链接发生循环跳转');
      visited.add(uri.toString());
      const scope = new ReadRetryScope({ retries: 2 });
      const { response } = await this.browser.send(
        'wopan',
        'GET',
        uri.toString(),
        { 'User-Agent': DESKTOP_UA },
        (address, sent) => scope.run(() => scope.execute(() => http.request('GET', address, { headers: sent, followRedirects: false }))),
        { credential: null, read: true },
      );
      const location = response.header('location');
      requireThat(
        [301, 302, 303, 307, 308].includes(response.status) && location,
        '联通分享短链接无法解析，请确认链接是否有效',
      );
      uri = new URL(location, uri);
    }
    throw new AppError('联通分享跳转次数过多，请使用官网完整分享链接');
  }

  /** 分享根目录列表（wopan.dart:205-247，游客可用）。 @returns {Promise<Record<string, any>[]>} */
  async shareRoot(share, credential) {
    const key = 'ShareFileDetail';
    const response = await this.browser.send(
      'wopan',
      'POST',
      `${PROTOCOL.origin}/wohome/dispatcher`,
      {
        'User-Agent': DESKTOP_UA,
        Origin: PROTOCOL.origin,
        Referer: `${PROTOCOL.origin}/h5/wocloudshare/`,
      },
      (address, sent) =>
        guarded(() =>
          http.request('POST', address, {
            body: JSON.stringify({
              header: protocolHeader('100002', key, this.now(), 100000 + randomInt(89999)),
              body: {
                clientId: ifEmpty(String(share.metadata?.clientId ?? ''), PROTOCOL.clientId),
                secret: true,
                secretType: 'ClientSecret',
                param: encryptParam(
                  { shareId: String(share.metadata?.shareId ?? ''), shareCode: String(share.metadata?.passcode ?? '') },
                  'api-user',
                  '',
                ),
              },
            }),
            headers: sent,
            contentType: 'application/json; charset=utf-8',
            followRedirects: false,
          }),
        ),
      { credential: credential ?? null, read: true },
    ).then((r) => r.response);
    const data = response.json;
    const rsp = jObj(data, 'RSP');
    const code = jStr(rsp, 'RSP_CODE');
    requireThat(
      response.successful && jStr(data, 'STATUS') === '200' && code === '0000',
      code === '130013'
        ? '联通分享文件已删除或分享已取消，请使用有效链接'
        : ifEmpty(jStr(rsp, 'RSP_DESC'), `联通分享解析失败（${code}），请检查链接和提取码`),
    );
    const raw = decodeValue(rsp.DATA, 'api-user', '');
    requireThat(
      Array.isArray(raw) && raw.every((item) => item && typeof item === 'object' && !Array.isArray(item)),
      '联通未返回有效分享文件列表',
    );
    return objects(raw);
  }

  /** entry → 归一化文件项（wopan.dart:267-288）。 */
  fileOf(entry, parent) {
    const id = ifEmpty(jStr(entry, 'id'), jStr(entry, 'fileId'));
    const name = ifEmpty(jStr(entry, 'name'), jStr(entry, 'fileName'));
    const type = jInt(entry, 'type', -1);
    requireThat(id && name && (type === 0 || type === 1), '联通云盘文件信息不完整');
    return {
      id,
      name,
      displayName: null,
      isDirectory: type === 0,
      size: jInt(entry, 'size', jInt(entry, 'fileSize')),
      parentId: parent,
      token: JSON.stringify({ fid: jStr(entry, 'fid'), fileType: jStr(entry, 'fileType') }),
      modifiedAt: personalCloudDate(jStr(entry, 'createTime')),
      thumbnailUrl: jStr(entry, 'thumbUrl'),
      hashType: null,
      hashValue: null,
    };
  }

  // ───────── 会话（token_session.dart 的 wopan 会话） ─────────

  /** @param {Record<string, any>|null} credential @param {{candidate?: boolean}} [options] */
  async openSession(credential, { candidate = false } = {}) {
    const session = this.sessions.open(credential ?? {}, { candidate });
    await this.sessions.fresh(session, (s) => this.renew(s));
    return session;
  }

  /** 续期（wopan.dart:402-426）。 */
  async renew(session) {
    const client = clientFor(session.credential);
    const { response, data, access } = await this.request(session, 'api-user', 'AppRefreshToken', {
      refreshToken: session.refresh,
      clientSecret: secretFor(client),
    });
    if (!response.successful || jStr(data, 'STATUS') !== '200' || jStr(jObj(data, 'RSP'), 'RSP_CODE') !== '0000') {
      throw new LoginRequired('联通云盘续期凭据已失效，请重新登录');
    }
    const tokens = this.checked(response, data, 'api-user', access, { client });
    this.sessions.update(session, this.sessions.refreshedFields(session, tokens));
  }

  /** dispatcher 请求（wopan.dart:318-362）。 */
  async request(session, channel, key, param, { read = false, classify = false } = {}) {
    const access = session.access;
    const client = clientFor(session.credential);
    const body = {
      header: protocolHeader(channel, key, this.now(), 100000 + randomInt(8999)),
      body: {
        ...(channel === 'api-user' ? { clientId: client } : {}),
        ...(classify ? { key: true } : { secret: true }),
        param: encryptParam(param, channel, access, client),
      },
    };
    const headers = {
      'User-Agent': DESKTOP_UA,
      Origin: 'https://pan.wo.cn',
      Referer: 'https://pan.wo.cn/',
      ...(access ? { Accesstoken: access } : {}),
      ...(client === PROTOCOL.webClientId ? webHeaders(this.now(), access) : {}),
    };
    const send = (address, sent) =>
      http.request('POST', address, {
        body: JSON.stringify(body),
        headers: sent,
        contentType: 'application/json; charset=utf-8',
        followRedirects: false,
      });
    const { response } = await this.browser.send(
      'wopan',
      'POST',
      `${PROTOCOL.origin}/${channel}/dispatcher`,
      headers,
      (address, sent) => (read ? guarded(() => send(address, sent)) : send(address, sent)),
      { credential: session.credential, read },
    );
    if (response.status === 401 || response.status === 403) {
      return { response, data: {}, access };
    }
    return { response, data: response.json, access };
  }

  /** @param {import('../core/http').HttpResult} response @param {Record<string, any>} data */
  unauthorized(response, data) {
    const rsp = jObj(data, 'RSP');
    const message = jStr(rsp, 'RSP_DESC');
    return (
      [401, 403].includes(response.status) ||
      (jStr(rsp, 'RSP_CODE') !== '0000' && /token|登录|令牌|鉴权/i.test(message))
    );
  }

  /** @param {Record<string, any>} data */
  checked(response, data, channel, access, { listResult = false, client = PROTOCOL.clientId } = {}) {
    const rsp = jObj(data, 'RSP');
    if (this.unauthorized(response, data)) {
      throw new LoginRequired('联通云盘登录已失效，请重新登录');
    }
    requireThat(
      response.successful && jStr(data, 'STATUS') === '200' && jStr(rsp, 'RSP_CODE') === '0000',
      `联通云盘请求失败（${ifEmpty(ifEmpty(jStr(rsp, 'RSP_CODE'), jStr(data, 'STATUS')), String(response.status))}），请稍后重试`,
    );
    const payload = rsp.DATA;
    if (payload === null || payload === undefined || payload === '') return {};
    const decoded = decodeValue(payload, channel, access, client);
    if (listResult && Array.isArray(decoded)) return { list: decoded };
    requireThat(!Array.isArray(decoded) && decoded && typeof decoded === 'object', '联通云盘响应格式错误');
    return decoded;
  }

  /** 业务调用：先按需续期，未授权时强刷一次再试（wopan.dart:434-475）。 */
  async call(session, key, param, { channel = 'wohome', read = false } = {}) {
    await this.sessions.fresh(session, (s) => this.renew(s));
    for (let attempt = 0; attempt < 2; attempt++) {
      const client = clientFor(session.credential);
      const merged = {
        ...param,
        ...(channel === 'wohome' && key !== 'ClassifyRule' ? { clientId: client } : {}),
        ...(key === 'AppQueryUser' ? { accessToken: session.access } : {}),
      };
      const { response, data, access } = await this.request(session, channel, key, merged, {
        read,
        classify: ['ClassifyRule', 'GetZoneInfo'].includes(key),
      });
      if (this.unauthorized(response, data) && attempt === 0) {
        await this.sessions.fresh(session, (s) => this.renew(s), { force: true, rejectedAccess: access });
        continue;
      }
      return this.checked(response, data, channel, access, { listResult: key === 'GetDownloadUrl', client });
    }
    throw new LoginRequired('联通云盘登录已失效，请重新登录');
  }

  /** 账号校验 + 容量（wopan.dart:477-495）。 */
  async account(session) {
    const user = await this.call(session, 'AppQueryUser', {}, { channel: 'api-user', read: true });
    requireThat(jStr(user, 'userId'), '联通云盘未返回有效账号信息');
    this.sessions.update(session, { userId: jStr(user, 'userId') });
    const quota = jObj(await this.call(session, 'QueryCloudUsageInfo', { phoneNum: jStr(user, 'userId') }, { read: true }), 'usageInfo');
    return {
      name: ifEmpty(jStr(user, 'userName'), '联通云盘用户'),
      total: jInt(quota, 'byteTotalSize'),
      used: jInt(quota, 'byteUsedSize'),
    };
  }

  async authenticate(credential) {
    const session = await this.openSession(credential ?? {}, { candidate: true });
    const account = await this.account(session);
    return { credentials: session.credential, account };
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录中国联通云盘', web: this.webLogin() };
      case 'token':
        return this.done(this.fieldsFrom(input.raw ?? ''), '请粘贴联通云盘的 refresh_token，或包含 access_token、refresh_token 的 JSON');
      case 'sms': {
        const mobile = String(input.mobile ?? '').trim();
        const sms = new WopanSmsLogin(this.browser, this.now);
        await sms.sendSms(mobile);
        data.mobile = mobile;
        data.expiresAt = this.now() + 600000;
        return { kind: 'sms', mobile: `${mobile.slice(0, 3)}****${mobile.slice(7)}`, expiresAt: data.expiresAt };
      }
      default:
        throw new AppError(`联通云盘不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web': {
        const raw = input?.webResult?.value ?? '';
        if (typeof raw !== 'string' || !raw.trim()) {
          return { kind: 'web', message: '请在网页中登录中国联通云盘', web: this.webLogin() };
        }
        const fields = this.fieldsFrom(raw);
        if (!Object.keys(fields).length) {
          return { kind: 'web', message: '请在网页中登录中国联通云盘', web: this.webLogin() };
        }
        return this.done(fields);
      }
      case 'sms': {
        requireThat(this.now() < data.expiresAt, '短信验证码已过期，请重新获取');
        const sms = new WopanSmsLogin(this.browser, this.now);
        const fields = await sms.login(data.mobile, String(input.code ?? ''));
        return this.done(fields);
      }
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  async done(credentials, invalidMessage = '联通云盘登录信息无效，请重试') {
    requireThat(credentials && Object.keys(credentials).length, invalidMessage);
    // 登录成功时绑定池里的浏览器身份（对应 CloudBrowserUa.bindCredential）
    const result = await this.authenticate(this.browser.bindCredential('wopan', credentials));
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 服务接口 ─────────

  async probe({ auth }) {
    const result = await this.authenticate(auth ?? {});
    return { ok: true, account: result.account, authPatch: changedKeys(auth, result.credentials) };
  }

  /** 分享有效性检测（_wopan，匿名）。 @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget((p) => this.checkIn(p, item));
  }

  /** @param {probe.ProbeHttp} p @param {{url: string, password?: string}} item */
  async checkIn(p, item) {
    let uri;
    try {
      uri = new URL(item.url);
    } catch {
      uri = null;
    }
    if (!uri) return probe.STATE.UNKNOWN;
    const httpsUri = (u) => {
      const next = new URL(u.toString());
      next.protocol = 'https:';
      next.port = '';
      return next;
    };
    for (let hop = 0; hop < 5; hop++) {
      const scheme = uri.protocol.replace(':', '');
      if (
        !['pan.wo.cn', 'panservice.mail.wo.cn'].includes(uri.hostname) ||
        uri.username ||
        uri.password ||
        !['http', 'https'].includes(scheme) ||
        (uri.port && Number(uri.port) !== (scheme === 'https' ? 443 : 80))
      ) {
        return probe.STATE.UNKNOWN;
      }
      if (scheme === 'http') uri = httpsUri(uri);
      const params = new Map();
      for (const [k, v] of new URLSearchParams(uri.search.replace(/^\?/, ''))) params.set(k.toLowerCase(), v);
      const fragmentText = uri.hash.slice(1).startsWith('/') || uri.hash.slice(1).startsWith('?') ? uri.hash.slice(1) : `?${uri.hash.slice(1)}`;
      if (!/^\/\/[^/]/.test(fragmentText)) {
        const qi = fragmentText.indexOf('?');
        if (qi >= 0) {
          for (const [k, v] of new URLSearchParams(fragmentText.slice(qi + 1))) params.set(k.toLowerCase(), v);
        }
      }
      const id = params.get('shareid') ?? params.get('surl') ?? '';
      if (id) {
        const client = [PROTOCOL.clientId, PROTOCOL.webClientId].includes(params.get('clientid') ?? '')
          ? params.get('clientid')
          : PROTOCOL.clientId;
        const now = this.now();
        const value = await p.json(`${PROTOCOL.origin}/wohome/dispatcher`, {
          body: {
            header: protocolHeader('100002', 'ShareFileDetail', now, (now % 90000) + 100000),
            body: {
              clientId: client,
              secret: true,
              secretType: 'ClientSecret',
              param: encryptParam(
                { shareId: id, shareCode: ifEmpty(String(item.password ?? ''), params.get('sharecode') ?? '') },
                'api-user',
                '',
                client,
              ),
            },
          },
          headers: { Origin: PROTOCOL.origin, Referer: `${PROTOCOL.origin}/h5/wocloudshare/` },
        });
        const rsp = jObj(value, 'RSP');
        if (jStr(rsp, 'RSP_CODE') !== '0000' || jStr(value, 'STATUS') !== '200') {
          return probe.failure(jStr(rsp, 'RSP_CODE'), jStr(rsp, 'RSP_DESC'), { invalid: new Set(['130013']) });
        }
        if (jInt(value, '_probe_http_status') >= 400) return probe.STATE.UNKNOWN;
        return probe.files(decodeValue(rsp.DATA, 'api-user', '', client), new Set(['id', 'fileId']));
      }
      if (uri.hostname === 'pan.wo.cn' && /^\/s\/[A-Za-z0-9_-]+\/?$/.test(uri.pathname)) {
        uri = httpsUri(uri);
        uri.hostname = 'panservice.mail.wo.cn';
      }
      const response = await p.request(uri.toString());
      const location = response.header('location');
      if (![301, 302, 303, 307, 308].includes(response.status) || !location) return probe.STATE.UNKNOWN;
      uri = new URL(location, uri);
    }
    return probe.STATE.UNKNOWN;
  }

  /** @param {{url: string, password?: string, auth?: any}} args */
  async shareResolve({ url, password = '', auth = null }) {
    const shareId = this.shareId(url);
    requireThat(shareId, '不是联通云盘分享链接');
    const location = await this.shareLocation({
      url,
      shareId,
      passcode: password || this.passcodeFromUrl(url) || undefined,
    });
    const share = {
      mode: 'share',
      title: '联通云盘分享',
      rootId: '0',
      metadata: { ...location },
      sourceLink: { url, shareId, passcode: location.passcode },
    };
    const entries = await this.shareRoot(share, auth);
    const ids = new Set();
    const files = [];
    for (const entry of entries) {
      const id = ifEmpty(jStr(entry, 'id'), jStr(entry, 'fileId'));
      if (ids.has(id)) continue;
      ids.add(id);
      files.push(this.fileOf(entry, share.rootId));
    }
    return { share, files, authPatch: {} };
  }

  async shareList({ share, parent = '', auth = null }) {
    const parentId = String(parent || share.rootId);
    // 去重（wenxi Dart Set.add 返回 bool；JS Set.add 恒返回 Set 本身，须显式 has/add）
    const unique = (entries) => {
      const ids = new Set();
      return entries.filter((e) => {
        const id = ifEmpty(jStr(e, 'id'), jStr(e, 'fileId'));
        if (ids.has(id)) return false;
        ids.add(id);
        return true;
      });
    };
    if (parentId === String(share.rootId)) {
      const entries = await this.shareRoot(share, auth);
      return { files: unique(entries).map((e) => this.fileOf(e, parentId)), authPatch: {} };
    }
    if (auth == null) throw new LoginRequired('浏览联通分享子目录需要先登录中国联通云盘');
    const session = await this.openSession(auth);
    const data = await this.call(session, 'QueryShareFiles', {
      directoryId: parentId,
      id: String(share.metadata?.shareId ?? ''),
    }, { read: true });
    const raw = data.files;
    requireThat(Array.isArray(raw) && raw.every((item) => item && typeof item === 'object'), '联通未返回有效分享文件列表');
    return {
      files: unique(objects(raw)).map((e) => this.fileOf(e, parentId)),
      authPatch: changedKeys(auth, session.credential),
    };
  }

  /** @param {{share: any, file: any, auth: any, forPlayback?: boolean}} args */
  async shareFileUrl({ share, file, auth, forPlayback = true }) {
    return this.fileUrl(share, file, auth);
  }

  async personalList({ parent = '0', auth }) {
    if (auth == null) throw new LoginRequired('请先登录中国联通云盘');
    const session = await this.openSession(auth);
    const files = [];
    const ids = new Set();
    for (let page = 0; page < 1000; page++) {
      const data = await this.call(
        session,
        'QueryAllFiles',
        { spaceType: '0', parentDirectoryId: parent, pageNum: page, pageSize: 100, sortRule: 1 },
        { read: true },
      );
      const raw = data.files;
      requireThat(Array.isArray(raw), '联通云盘未返回有效文件列表');
      const entries = objects(raw);
      requireThat(entries.length === raw.length, '联通云盘文件列表包含无效项目');
      let added = 0;
      for (const entry of entries) {
        const file = this.fileOf(entry, parent);
        if (ids.has(file.id)) continue;
        ids.add(file.id);
        added++;
        files.push(file);
      }
      if (entries.length < 100) return { files, authPatch: changedKeys(auth, session.credential) };
      requireThat(added > 0, '联通云盘分页重复，请刷新重试');
    }
    throw new AppError('联通云盘目录项目过多，请分目录打开');
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    return this.fileUrl({ mode: 'personal', rootId: '0' }, file, auth);
  }

  /** 取链（wopan.dart:656-724）：V2 失败换 V1，再换 tjdownload 节点。 */
  async fileUrl(share, file, auth) {
    requireThat(!file.isDirectory, '请选择要下载的文件');
    if (share.mode === 'share' && auth == null) {
      throw new LoginRequired('联通分享下载需要先登录中国联通云盘');
    }
    const session = await this.openSession(auth);
    const fileData = this.fileTokenData(file);
    let fid = jStr(fileData, 'fid');
    if (!fid && file.parentId) {
      const listed = await this.listFor(share, file.parentId, session);
      const current = listed.find((f) => f.id === file.id && !f.isDirectory);
      if (current) fid = jStr(this.fileTokenData(current), 'fid');
    }
    requireThat(fid, '联通云盘文件下载标识缺失，请刷新列表');
    const data = await this.call(session, 'GetDownloadUrlV2', { type: '1', fidList: [fid] }, { read: true });
    const result = objects(data.list).find((item) => jStr(item, 'fid') === fid);
    requireThat(result, '联通云盘未返回该文件的下载地址');
    let address = checkedCloudUrl(jStr(result, 'downloadUrl'), '联通云盘下载地址无效');
    if (new URL(address).hostname.endsWith('.pan.wo.cn') && (await this.downloadAvailable(address, file.size)) === false) {
      const fallback = await this.call(session, 'GetDownloadUrl', { spaceType: '0', fidList: [fid] }, { read: true });
      const alternative = objects(fallback.list).find((item) => jStr(item, 'fid') === fid);
      requireThat(alternative, '联通下载节点暂时不可用，请稍后重试');
      address = checkedCloudUrl(jStr(alternative, 'downloadUrl'), '联通云盘下载地址无效');
      if ((await this.downloadAvailable(address, file.size)) === false) {
        requireThat(new URL(address).hostname === 'hydownload.pan.wo.cn', '联通下载节点暂时不可用，请稍后重试');
        const candidateUri = new URL(address);
        candidateUri.hostname = 'tjdownload.pan.wo.cn';
        candidateUri.port = '';
        const candidate = candidateUri.toString();
        requireThat((await this.downloadAvailable(candidate, file.size)) !== false, '联通下载节点暂时不可用，请稍后重试');
        address = candidate;
      }
    }
    return {
      url: address,
      headers: DOWNLOAD_HEADERS,
      fileName: file.name,
      expectedSize: file.size,
      checksumType: null,
      checksumValue: null,
      guestDownload: false,
      expiresAt: null,
      cleanupToken: null,
      authPatch: changedKeys(auth, session.credential),
    };
  }

  /** share / personal 两个形态下的列目录（share 走 shareList 的路由）。 */
  async listFor(share, parent, session) {
    if (share.mode !== 'share') {
      const files = [];
      const ids = new Set();
      for (let page = 0; page < 1000; page++) {
        const data = await this.call(
          session,
          'QueryAllFiles',
          { spaceType: '0', parentDirectoryId: parent, pageNum: page, pageSize: 100, sortRule: 1 },
          { read: true },
        );
        const raw = data.files;
        requireThat(Array.isArray(raw), '联通云盘未返回有效文件列表');
        const entries = objects(raw);
        let added = 0;
        for (const entry of entries) {
          const file = this.fileOf(entry, parent);
          if (ids.has(file.id)) continue;
          ids.add(file.id);
          added++;
          files.push(file);
        }
        if (entries.length < 100) return files;
        requireThat(added > 0, '联通云盘分页重复，请刷新重试');
      }
      throw new AppError('联通云盘目录项目过多，请分目录打开');
    }
    if (String(parent) === String(share.rootId)) {
      const entries = await this.shareRoot(share, session.credential);
      return entries.map((e) => this.fileOf(e, parent));
    }
    const data = await this.call(session, 'QueryShareFiles', {
      directoryId: parent,
      id: String(share.metadata?.shareId ?? ''),
    }, { read: true });
    requireThat(Array.isArray(data.files) && data.files.every((item) => item && typeof item === 'object'), '联通未返回有效分享文件列表');
    return objects(data.files).map((e) => this.fileOf(e, parent));
  }

  fileTokenData(file) {
    try {
      const value = JSON.parse(file.token ?? '');
      return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } catch {
      return {};
    }
  }

  /** 直链可用性探测（wopan.dart:627-654）：一次尝试，网络失败返回 null。 */
  async downloadAvailable(address, size) {
    const scope = new ReadRetryScope({ retries: 0 });
    let pre;
    try {
      pre = await scope.run(() => scope.execute(() => http.peek(address, DOWNLOAD_HEADERS, { maxBytes: 1 })));
    } catch (e) {
      if (e && e.retryable) {
        // wenxi wopan.dart:647-653：带 HTTP 状态的可重试失败 = 已证实坏链 → false
        // 触发 V1/tjdownload 降链；无状态（断网类）= null 交给下游校验
        return e.status == null ? null : false;
      }
      throw e;
    }
    const range = pre.header('content-range').trim();
    if (pre.status === 206) {
      const match = /^bytes 0-0\/(\d+)$/i.exec(range);
      return match !== null && parseInt(match[1], 10) === size;
    }
    if (pre.status === 200) {
      return parseInt(pre.header('content-length'), 10) === size;
    }
    return size === 0 && pre.status === 416 && range === 'bytes */0';
  }
}

/** 官方 H5 短信登录（wopan_login.dart，不开网页）。 */
class WopanSmsLogin {
  /** @param {CloudBrowserUa} browser @param {() => number} now */
  constructor(browser, now) {
    this.browser = browser;
    this.now = now;
  }

  static validMobile(value) {
    return /^1[0-9]{10}$/.test(String(value).trim());
  }

  /** @param {Record<string, any>} body @param {{sending?: boolean}} [options] */
  async post(path, body, { sending = false } = {}) {
    const failure = sending ? '联通短信发送失败，请稍后重试或切换网页登录' : '联通短信登录失败，请检查验证码或切换网页登录';
    const { response } = await this.browser.send(
      'wopan',
      'POST',
      `${PROTOCOL.origin}/api-user/${path}`,
      webHeaders(this.now()),
      (address, sent) =>
        http.request('POST', address, {
          body: JSON.stringify(body),
          headers: sent,
          contentType: 'application/json; charset=utf-8',
          followRedirects: false,
        }),
      { credential: null, read: false },
    );
    requireThat(response.status !== 429, '验证码请求过于频繁，请稍后重试');
    requireThat(response.successful, failure);
    let data;
    try {
      data = response.json;
    } catch {
      throw new AppError(failure);
    }
    const rsp = jObj(data, 'RSP');
    requireThat(
      (jStr(data, 'STATUS') === '' || jStr(data, 'STATUS') === '200') && jStr(rsp, 'RSP_CODE') === '0000',
      sending ? failure : '短信验证码错误、已过期或登录受限，请重新获取验证码或切换网页登录',
    );
    return rsp;
  }

  async sendSms(mobile) {
    mobile = String(mobile).trim();
    requireThat(WopanSmsLogin.validMobile(mobile), '请输入正确的手机号');
    await this.post(
      'sendMessageCodeBase',
      {
        func: 'app_send',
        clientId: PROTOCOL.webClientId,
        param: encryptParam({ operateType: '1', phone: mobile }, 'api-user', '', PROTOCOL.webClientId),
      },
      { sending: true },
    );
  }

  /** @returns {Promise<Record<string, string>>} 凭据字段 */
  async login(mobile, code) {
    requireThat(WopanSmsLogin.validMobile(mobile), '请输入正确的手机号');
    code = String(code).trim();
    requireThat(/^[0-9]{6}$/.test(code), '请输入6位短信验证码');
    const rsp = await this.post('dispatcher', {
      header: protocolHeader('api-user', 'LoginByMobileV2', this.now(), 100000 + randomInt(89999)),
      body: {
        clientId: PROTOCOL.webClientId,
        param: encryptParam(
          { clientSecret: PROTOCOL.webClientSecret, phone: mobile, smsCode: code },
          'api-user',
          '',
          PROTOCOL.webClientId,
        ),
      },
    });
    const tokens = decodeData(rsp.DATA, 'api-user', '', PROTOCOL.webClientId);
    const fields = webTokens.fields('wopan', JSON.stringify(tokens));
    requireThat(
      webTokens.validToken(String(fields.accessToken ?? '')) && webTokens.validToken(String(fields.refreshToken ?? '')),
      '联通云盘未返回有效登录凭据，请重试或切换网页登录',
    );
    const seconds = jInt(tokens, 'expires_in', jInt(tokens, 'expiresIn'));
    return {
      ...fields,
      clientId: PROTOCOL.webClientId,
      username: mobile,
      ...(fields.expiresAt ? {} : seconds > 0 ? { expiresAt: String(this.now() + seconds * 1000) } : {}),
    };
  }
}

module.exports = { WopanDriver, WopanSmsLogin, PROTOCOL, webHeaders, encryptParam, decodeValue, protocolHeader, personalCloudDate };
