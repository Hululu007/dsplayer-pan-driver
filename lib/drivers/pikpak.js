'use strict';
// PikPak 网盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/pikpak.dart      PikPakConnector（协议参考 NihilDigit/pikpak-kotlin，
//                                       captcha_sign 盐链 / 登录 / 刷新 / 分享 / 转存取链）
//   lib/domain/pikpak_web_login.dart    PikPakWebLogin.readScript（网页登录采集脚本）
//   lib/domain/auth.dart                WebLoginTarget.targets[pikpak]、LoginCredentials 的
//                                       plausible / normalize / candidate（WebTokens.fields pikpak 分支）
//   lib/domain/links.dart               pikpak 的 shareId（/s/<id>）与提取码识别
// 无状态化改造（唯一偏差）：wenxi 的 CredentialStore 替换为「壳带 auth、响应回 authPatch」，
// 清理登记的凭据快照放进 cleanup.args；请求地址、captcha 盐链、判据、错误文案原样保留。
// 未移植：上传（pikpak.dart upload，分块 SHA1 + OSS 直传）、建分享、重命名、移动、删除（管理接口）。
// 临时目录清理走 B 形态：{drive:'pikpak', args:{folderId, name, credential}}，由 runCleanup 执行。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, jList, ifEmpty, query, newId, sleep } = require('../core/json');
const http = require('../core/http');
const { CloudBrowserUa } = require('../core/ua_pool');
const { guarded } = require('../core/retry');
const { TokenSessions, checkedCloudUrl, cloudFileName } = require('../core/token_session');
const webTokens = require('../core/web_tokens');
const links = require('../core/links');

const API = 'https://api-drive.mypikpak.com';
const USER_API = 'https://user.mypikpak.com';
const CLIENT_ID = 'YNxT9w7GMdWvEOKa';
const SECRET = 'dbw2OtmVEeuUvIptb1Coyg';
const UA_ANDROID = 'ANDROID-com.pikcloud.pikpak/1.21.0';
// WebLoginTarget.desktopUserAgent（auth.dart:820），web 客户端请求头用
const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
// 官方网页前端的 captcha 档案（build d254e901）；web token / refresh token 属于该客户端
const WEB_CLIENT_ID = 'YUMx5nI8ZU8Ap8pm';
const WEB_VERSION = '2.0.0';
const WEB_TIMESTAMP = '1792067577543';
const SALTS = [
  '',
  'E32cSkYXC2bciKJGxRsE8ZgwmH/YwkvpD6/O9guSOa2irCwciH4xPHaH',
  'QtqgfMgHP2TFl',
  'zOKgHT56L7nIzFzDpUGhpWFrgP53m3G6ML',
  'S',
  'THxpsktzfFXizUv7DK1y/N7NZ1WhayViluBEvAJJ8bA1Wr6',
  'y9PXH3xGUhG/zQI8CaapRw2LhldCaFM9CRlKpZXJvj+pifu',
  '+RaaG7T8FRTI4cP019N5y9ofLyHE9ySFUr',
  '6Pf1l8UTeuzYldGtb/d',
];
const WEB_SALTS = [
  'C9qPpZLN8ucRTaTiUMWYS9cQvWOE',
  '+r6CQVxjzJV6LCV',
  'F',
  'pFJRC',
  '9WXYIDGrwTCz2OiVlgZa90qpECPD6olt',
  '/750aCr4lm/Sly/c',
  'RB+DT/gZCrbV',
  '',
  'CyLsf7hdkIRxRm215hl',
  '7xHvLi2tOYP0Y92b',
  'ZGTXXxu8E/MIWaEDB+Sm/',
  '1UI3',
  'E7fP5Pfijd+7K+t6Tg/NhuLq0eEUVChpJSkrKxpO',
  'ihtqpG6FMt65+Xk+tWUH2',
  'NhXXU9rg4XXdzo7u5o',
];

/** @param {string} id */
function pikpakId(id) {
  requireThat(/^[A-Za-z0-9_-]+$/.test(String(id ?? '')), 'PikPak 文件标识无效，请刷新列表');
  return String(id);
}

const isCode = (value) => String(value).length > 0 && !['http', 'https'].includes(String(value).toLowerCase());

/** 主路径 + hash 路由两段（links.dart:463 _parts）。 @param {string} url @returns {URL[]} */
function routeParts(url) {
  let uri;
  try {
    uri = new URL(url);
  } catch {
    return [];
  }
  const parts = [uri];
  const fragment = uri.hash.slice(1);
  const route = fragment.startsWith('/') || fragment.startsWith('?') ? fragment : `?${fragment}`;
  try {
    const parsed = new URL(route, 'https://mypikpak.invalid');
    if (parsed.host === 'mypikpak.invalid') parts.push(parsed);
  } catch {
    /* 非法 hash 忽略 */
  }
  return parts;
}

/** 提取码：pass_code 优先，别名次之（links.dart:328-339）。 @param {string} url */
function pikpakCode(url) {
  for (const part of routeParts(url)) {
    const params = {};
    for (const [key, value] of new URLSearchParams(part.search)) params[key.toLowerCase()] = value;
    for (const key of ['pass_code', 'pwd', 'pass', 'passcode', 'password']) {
      const value = String(params[key] ?? '');
      if (/^[A-Za-z0-9]{4,10}$/.test(value) && isCode(value)) return value;
    }
  }
  return null;
}

function hostIsPikpak(url) {
  try {
    const uri = new URL(url);
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return false;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    return ['mypikpak.com', 'mypikpak.net'].some((domain) => host === domain || host.endsWith(`.${domain}`));
  } catch {
    return false;
  }
}

// ───────── 网页登录采集脚本（pikpak_web_login.dart:6-76 readScript 原样移植） ─────────

const READ_SCRIPT = `(() => {
  const client = 'YUMx5nI8ZU8Ap8pm';
  const prefix = 'credentials_' + client;
  const stores = [];
  for (const name of ['localStorage', 'sessionStorage']) {
    try { if (window[name]) stores.push(window[name]); } catch (_) {}
  }
  const read = (store, key) => {
    try {
      let value = store.getItem(key);
      for (let depth = 0; depth < 3 && typeof value === 'string'; depth++) {
        // 长十进制账号/设备 ID 不能按数字解析（会丢精度）
        if (!['"', '{', '['].includes(value.trim().charAt(0))) break;
        try { value = JSON.parse(value); } catch (_) { break; }
      }
      return value;
    } catch (_) { return null; }
  };
  const text = value => typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '';
  const subject = data => text(data.sub || data.user_id || data.userId);
  const sub = stores.map(store => text(read(store, 'current_sub'))).find(Boolean) || '';
  const decode = value => {
    for (let depth = 0; depth < 5; depth++) {
      if (typeof value === 'string') {
        try { value = JSON.parse(value); } catch (_) { return null; }
      } else if (value && typeof value === 'object' && !Array.isArray(value)) {
        if (value.access_token || value.accessToken || value.refresh_token || value.refreshToken) return value;
        value = value.credentials || value.token || value.data;
      } else { return null; }
    }
    return null;
  };
  for (const store of stores) {
    const keys = sub ? [prefix + '@' + sub, prefix, 'credentials@' + sub, 'credentials', 'token']
      : [prefix, 'credentials', 'token'];
    for (const key of keys) {
      const data = decode(read(store, key));
      if (!data) continue;
      const owner = subject(data);
      // 通用/旧键永远不能证明是另一个账号登录的
      if (sub && owner !== sub) continue;
      const declaredClient = text(data.client_id || data.clientId);
      if (declaredClient && declaredClient !== client) continue;
      const result = {
        access_token: data.access_token || data.accessToken || '',
        refresh_token: data.refresh_token || data.refreshToken || '',
        sub: owner,
        client_id: client,
        expires_at: data.expires_at || data.expiresAt || data.expire_time || '',
        name: text(data.name || data.nickname),
        device_id: text(data.device_id || data.deviceId),
      };
      if (!result.device_id) {
        for (const source of [store, ...stores.filter(item => item !== store)]) {
          const device = text(read(source, 'deviceid')) || text(read(source, '_deviceid'));
          if (device) { result.device_id = device.split('.').pop().slice(0, 32); break; }
        }
      }
      const captcha = decode(read(store, 'captcha_' + client)) || read(store, 'captcha_' + client);
      if (captcha && typeof captcha === 'object' && !Array.isArray(captcha) &&
          (!subject(captcha) || subject(captcha) === owner) &&
          Date.parse(captcha.expires_at || captcha.expiresAt || '') > Date.now()) {
        result.captcha_token = captcha.captcha_token || captcha.token || '';
      }
      return JSON.stringify(result);
    }
  }
  return '';
})()`;

/** 新旧凭据的差异（只回变化的键）。 @param {Record<string, any>|null} before @param {Record<string, any>} after */
function changedKeys(before, after) {
  const patch = {};
  for (const [key, value] of Object.entries(after ?? {})) {
    if (before?.[key] !== value) patch[key] = value;
  }
  return patch;
}

class PikPakDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.executeCleanup = deps.runCleanup ?? (async () => undefined);
    this.sessions = new TokenSessions({ key: 'pikpak', shortName: 'PikPak' }, { now: this.now });
    this.browserUa = new CloudBrowserUa();
    this.gateTail = Promise.resolve();
  }

  meta() {
    return {
      id: 'pikpak',
      label: 'PikPak网盘',
      version: '0.1.0',
      loginModes: ['web', 'password', 'token'],
      supportsShare: true,
      // 分享解析匿名可用；播放/下载必须登录（分享文件需转存到个人盘）
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: false,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/pikpak.dart',
          'lib/domain/pikpak_web_login.dart',
          'lib/domain/auth.dart',
          'lib/domain/links.dart',
          'lib/domain/web_tokens.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[pikpak]），壳据此开登录 WebView。 */
  webLogin() {
    return {
      url: 'https://mypikpak.com/drive/all',
      // 契约 §四.3：allowedHosts 是裸 host（壳按 host 匹配；带 scheme 不命中）
      allowedHosts: ['mypikpak.com', 'user.mypikpak.com', 'api-drive.mypikpak.com'],
      capture: 'script',
      script: READ_SCRIPT,
      scriptIntervalMs: 500,
      userAgent: DESKTOP_UA,
      desktopMode: true,
      storageOrigins: ['https://www.mypikpak.com'],
    };
  }

  // ───────── 凭据 ─────────

  /** @param {string} raw */
  plausible(raw) {
    return webTokens.plausible('pikpak', String(raw ?? ''));
  }

  normalize(raw) {
    const value = String(raw ?? '').trim();
    requireThat(this.plausible(value), '请粘贴 PikPak 的登录令牌 JSON（access_token、refresh_token）；也可切换账号密码登录');
    return value;
  }

  /** 直填原文 → 凭据字段（LoginCredentials.candidate(pikpak)）。 @param {string} raw */
  candidate(raw) {
    return webTokens.fields('pikpak', this.normalize(raw));
  }

  /** @param {string} url */
  shareId(url) {
    return hostIsPikpak(url) ? links.pathId(url, '^/s/([A-Za-z0-9_-]+)') : null;
  }

  /** @param {import('../core/token_session').TokenSession} session */
  clientOf(session) {
    return session.field('clientId') === WEB_CLIENT_ID ? WEB_CLIENT_ID : CLIENT_ID;
  }

  // ───────── 请求（pikpak.dart:78 _raw / 109 _checked） ─────────

  /**
   * 所有 HTTP 都经 CloudBrowserUa（wenxi 里 PikPakConnector 挂 browser(pikpak) JsonHttp）。
   * @param {import('../core/token_session').TokenSession|Record<string, any>|null} owner 会话或凭据（UA 身份归属）
   * @param {string} method @param {string} url @param {string} device
   * @param {{body?: Record<string, any>, access?: string, captcha?: string, client?: string}} [options]
   */
  async raw(owner, method, url, device, { body, access = '', captcha = '', client = CLIENT_ID } = {}) {
    const headers = {
      'User-Agent': client === WEB_CLIENT_ID ? DESKTOP_UA : UA_ANDROID,
      'X-Device-Id': device,
      'X-Client-Id': client,
      ...(client === WEB_CLIENT_ID
        ? { Origin: 'https://mypikpak.com', Referer: 'https://mypikpak.com/', 'X-Sdk-Version': '8.1.4', 'X-Protocol-Version': '301' }
        : {}),
      ...(access ? { Authorization: `Bearer ${access}` } : {}),
      ...(captcha ? { 'X-Captcha-Token': captcha } : {}),
    };
    const credential = owner ? owner.credential ?? owner : null;
    const request = (address, sent) =>
      http.request(method, address, {
        headers: sent,
        ...(body == null ? {} : { body: JSON.stringify(body) }),
        ...(body == null ? {} : { contentType: 'application/json' }),
        followRedirects: false,
      });
    const isRead = ['GET', 'HEAD'].includes(method.toUpperCase());
    const send = async () =>
      // CloudBrowserUa.send 返回 {response, userAgent}
      (await this.browserUa.send('pikpak', method, url, headers, request, { credential, read: isRead })).response;
    return isRead ? guarded(send) : send();
  }

  /** @param {import('../core/http').HttpResult} response */
  checked(response) {
    if (response.status === 401) {
      throw new LoginRequired('PikPak 登录已过期，请重新登录');
    }
    const data = response.body.trim() === '' && response.successful ? {} : response.json;
    const error = jStr(data, 'error');
    if (jInt(data, 'error_code') === 4126 || ['unauthenticated', 'invalid_grant', 'invalid_refresh_token'].includes(error)) {
      throw new LoginRequired('PikPak 登录已过期，请重新登录');
    }
    if (!response.successful || jInt(data, 'error_code') !== 0 || error) {
      const message =
        error === 'file_restore_own'
          ? '这是当前账号自己的分享，请在个人网盘中下载'
          : ['captcha_required', 'captcha_invalid', 'captcha_token_invalid'].includes(error)
            ? 'PikPak 需要安全验证，请切换网页登录后重试'
            : ['invalid_account_or_password', 'invalid_password'].includes(error)
              ? 'PikPak 账号或密码不正确'
              : ['space_not_enough', 'storage_space_not_enough'].includes(error)
                ? 'PikPak 空间不足，请清理空间后重试'
                : `PikPak 请求失败（${/^[a-zA-Z0-9_]{1,80}$/.test(error) ? error : response.status}），请稍后重试`;
      throw new AppError(message);
    }
    return data;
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

  // ───────── captcha（pikpak.dart:145 _captcha） ─────────

  /**
   * @param {string} device @param {string} action
   * @param {{username?: string, user?: string, previous?: string, client?: string}} [options]
   */
  async captcha(device, action, { username = '', user = '', previous = '', client = CLIENT_ID } = {}) {
    const web = client === WEB_CLIENT_ID;
    const timestamp = web ? WEB_TIMESTAMP : `${this.now()}`;
    const version = web ? WEB_VERSION : '1.21.0';
    const packageName = web ? 'mypikpak.com' : 'com.pikcloud.pikpak';
    let sign = `${client}${version}${packageName}${device}${timestamp}`;
    const crypto = require('../core/crypto');
    for (const salt of web ? WEB_SALTS : SALTS) {
      sign = crypto.md5(`${sign}${salt}`);
    }
    const result = this.checked(
      await this.raw(null, 'POST', `${USER_API}/v1/shield/captcha/init`, device, {
        client,
        body: {
          client_id: client,
          device_id: device,
          action,
          ...(username ? {} : { captcha_token: previous }),
          meta: username
            ? { username }
            : { captcha_sign: `1.${sign}`, user_id: user, package_name: packageName, client_version: version, timestamp },
          ...(username ? {} : { redirect_uri: web ? 'https://mypikpak.com/loading' : 'https://api.mypikpak.com/v1/auth/callback' }),
        },
      }),
    );
    requireThat(!jStr(result, 'url'), 'PikPak 需要安全验证，请切换网页登录完成验证');
    const token = jStr(result, 'captcha_token');
    requireThat(webTokens.validToken(token), 'PikPak 未返回验证凭据，请使用网页登录');
    return token;
  }

  // ───────── 会话（pikpak.dart:231 _session / 247 _renew / 265 _call） ─────────

  /** @param {Record<string, any>|null} credential @param {{candidate?: boolean}} [options] */
  async session(credential, { candidate = false } = {}) {
    const session = this.sessions.open(credential ?? {}, { candidate });
    if (!session.field('deviceId')) {
      await this.gate(async () => {
        if (!session.field('deviceId')) {
          await this.sessions.update(session, { deviceId: newId().replaceAll('-', '') });
        }
      });
    }
    await this.sessions.fresh(session, (s) => this.renew(s));
    return session;
  }

  /** @param {import('../core/token_session').TokenSession} session */
  async renew(session) {
    const client = this.clientOf(session);
    const result = this.checked(
      await this.raw(session, 'POST', `${USER_API}/v1/auth/token`, session.field('deviceId'), {
        client,
        body: {
          client_id: client,
          ...(client === CLIENT_ID ? { client_secret: SECRET } : {}),
          grant_type: 'refresh_token',
          refresh_token: session.refresh,
        },
      }),
    );
    await this.sessions.update(session, this.sessions.refreshedFields(session, result));
  }

  /**
   * @param {import('../core/token_session').TokenSession} session
   * @param {string} method @param {string} path
   * @param {{body?: Record<string, any>, params?: Record<string, any>, user?: boolean}} [options]
   */
  async call(session, method, path, { body, params = {}, user = false } = {}) {
    await this.sessions.fresh(session, (s) => this.renew(s));
    const url = query(`${user ? USER_API : API}${path}`, params);
    let refreshed = false;
    let recaptcha = false;
    for (;;) {
      const access = session.access;
      const captcha = session.field('captchaToken');
      const response = await this.raw(session, method, url, session.field('deviceId'), {
        client: this.clientOf(session),
        access,
        captcha,
        body,
      });
      if (response.status === 401 && !refreshed) {
        refreshed = true;
        await this.sessions.fresh(session, (s) => this.renew(s), { force: true, rejectedAccess: access });
        continue;
      }
      const data = response.body.trim() === '' && response.successful ? {} : response.json;
      if (!recaptcha && ['captcha_required', 'captcha_invalid', 'captcha_token_invalid'].includes(jStr(data, 'error'))) {
        recaptcha = true;
        await this.gate(async () => {
          if (session.field('captchaToken') !== captcha) return;
          const actionPath = path.startsWith('/drive/v1/files/') ? '/drive/v1/files' : path;
          const token = await this.captcha(session.field('deviceId'), `${method}:${user ? USER_API + path : actionPath}`, {
            user: session.field('userId'),
            previous: captcha,
            client: this.clientOf(session),
          });
          await this.sessions.update(session, { captchaToken: token });
        });
        continue;
      }
      return this.checked(response);
    }
  }

  // ───────── 账号（pikpak.dart:330 _account） ─────────

  /** @param {import('../core/token_session').TokenSession} session */
  async account(session) {
    const user = await this.call(session, 'GET', '/v1/user/me', { user: true });
    requireThat(jStr(user, 'sub'), 'PikPak 未返回账号标识');
    await this.sessions.update(session, { userId: jStr(user, 'sub'), nickname: ifEmpty(jStr(user, 'name'), 'PikPak 用户') });
    const quota = jObj(await this.call(session, 'GET', '/drive/v1/about'), 'quota');
    return { name: session.field('nickname'), used: jInt(quota, 'usage'), total: jInt(quota, 'limit') };
  }

  /** 登录确认（pikpak.dart:345 authenticate）。 @param {Record<string, any>|null} credential */
  async authenticate(credential) {
    const session = await this.session(credential, { candidate: true });
    const account = await this.account(session);
    return { credentials: session.credential, account };
  }

  // ───────── 文件项（pikpak.dart:365 _file；hash 是 GCID，不当整文件摘要） ─────────

  /** @param {Record<string, any>} data @param {{parent?: string|null, token?: string}} [options] */
  file(data, { parent = null, token = '' } = {}) {
    const name = jStr(data, 'name');
    requireThat(name, 'PikPak 文件名称缺失，请刷新列表');
    return {
      id: pikpakId(jStr(data, 'id')),
      name,
      displayName: null,
      size: jInt(data, 'size'),
      isDirectory: jStr(data, 'kind') === 'drive#folder',
      parentId: parent ?? jStr(data, 'parent_id'),
      modifiedAt: ifEmpty(jStr(data, 'modified_time'), jStr(data, 'created_time')),
      token,
      thumbnailUrl: jStr(data, 'thumbnail_link'),
      hashType: null,
      hashValue: null,
    };
  }

  /** @param {Record<string, any>} data */
  shareStatus(data) {
    const status = jStr(data, 'share_status');
    if (!status || status === 'OK') return;
    const message = {
      PASS_CODE_EMPTY: 'PikPak 分享需要提取码，请填写后重试',
      PASS_CODE_ERROR: 'PikPak 分享提取码错误，请重新填写',
      DELETED: 'PikPak 分享已失效或被取消',
      EXPIRED: 'PikPak 分享已失效或被取消',
      NOT_FOUND: 'PikPak 分享已失效或被取消',
    }[status];
    throw new AppError(message ?? `PikPak 分享暂不可访问（${status}）`);
  }

  /** 分享读（pikpak.dart:392 _shareRead）。 @param {any} share @param {{parent?: string, page?: string, opening?: boolean, credential?: Record<string, any>|null}} [options] */
  async shareRead(share, { parent = '', page = '', opening = false, credential = null } = {}) {
    const response = await this.raw(credential, 'GET', query(`${API}/drive/v1/share${opening ? '' : '/detail'}`, {
      share_id: jStr(share.metadata, 'shareId'),
      limit: 100,
      thumbnail_size: 'SIZE_SMALL',
      ...(opening && jStr(share.metadata, 'code') ? { pass_code: jStr(share.metadata, 'code') } : {}),
      ...(!opening ? { pass_code_token: jStr(share.metadata, 'passCodeToken') } : {}),
      ...(parent ? { parent_id: parent } : {}),
      ...(page ? { page_token: page } : {}),
    }), jStr(share.metadata, 'deviceId'));
    const data = this.checked(response);
    this.shareStatus(data);
    requireThat(Array.isArray(data.files), 'PikPak 分享列表格式异常');
    return data;
  }

  // ───────── 列目录（pikpak.dart:449 _personalList / 481 list） ─────────

  /** @param {import('../core/token_session').TokenSession} session @param {string} parent */
  async personalListIn(session, parent) {
    const result = [];
    const pages = new Set();
    let page = '';
    do {
      requireThat(!pages.has(page), 'PikPak 分页重复，请稍后刷新');
      pages.add(page);
      const data = await this.call(session, 'GET', '/drive/v1/files', {
        params: {
          parent_id: parent,
          limit: 500,
          page_token: page,
          thumbnail_size: 'SIZE_SMALL',
          with_audit: false,
          filters: JSON.stringify({ trashed: { eq: false } }),
        },
      });
      requireThat(Array.isArray(data.files), 'PikPak 文件列表格式异常');
      result.push(...jList(data, 'files').map((row) => this.file(row)));
      page = jStr(data, 'next_page_token');
    } while (page);
    return result;
  }

  /**
   * @param {any} share @param {string} parentId @param {Record<string, any>|null} credential
   * @returns {Promise<{files: any[], authPatch: Record<string, string>}>}
   */
  async list(share, parentId, credential) {
    if (share.mode === 'personal') {
      if (credential == null) throw new LoginRequired('请先登录 PikPak');
      const before = { ...credential };
      const session = await this.session(credential);
      const files = await this.personalListIn(session, parentId);
      return { files, authPatch: changedKeys(before, session.credential) };
    }
    // 文件夹 id 携带祖先链，转存时可还原嵌套层级
    const ancestors = parentId ? parentId.split('/').map(pikpakId) : [];
    const result = [];
    const pages = new Set();
    let page = '';
    do {
      requireThat(!pages.has(page), 'PikPak 分享分页重复，请重新解析');
      pages.add(page);
      const data = await this.shareRead(share, {
        parent: ancestors.length ? ancestors[ancestors.length - 1] : '',
        page,
        credential,
      });
      for (const row of jList(data, 'files')) {
        const entry = this.file(row, { parent: parentId, token: JSON.stringify(ancestors) });
        result.push(
          entry.isDirectory
            ? {
                id: [...ancestors, entry.id].join('/'),
                name: entry.name,
                displayName: null,
                isDirectory: true,
                parentId,
                size: 0,
                modifiedAt: entry.modifiedAt,
                token: entry.token,
                thumbnailUrl: null,
                hashType: null,
                hashValue: null,
              }
            : entry,
        );
      }
      page = jStr(data, 'next_page_token');
    } while (page);
    return { files: result, authPatch: {} };
  }

  // ───────── 转存（pikpak.dart:529 _folder / 628 _restore） ─────────

  /** @param {import('../core/token_session').TokenSession} session @param {string} parent @param {string} name */
  async folder(session, parent, name) {
    cloudFileName(name);
    return this.file(jObj(await this.call(session, 'POST', '/drive/v1/files', {
      body: { kind: 'drive#folder', name, parent_id: parent },
    }), 'file'));
  }

  /** @param {import('../core/token_session').TokenSession} session @param {any} share @param {any[]} files @param {string} target */
  async restore(session, share, files, target) {
    requireThat(share.mode === 'share', '请先打开 PikPak 分享');
    const groups = new Map();
    for (const item of files) {
      const key = item.token || '[]';
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(item);
    }
    for (const [key, group] of groups.entries()) {
      const ancestors = JSON.parse(key).map((value) => pikpakId(String(value)));
      for (let offset = 0; offset < group.length; offset += 100) {
        const data = await this.call(session, 'POST', '/drive/v1/share/restore', {
          body: {
            share_id: jStr(share.metadata, 'shareId'),
            pass_code_token: jStr(share.metadata, 'passCodeToken'),
            file_ids: group.slice(offset, offset + 100).map((item) => pikpakId(item.id.split('/').pop())),
            ancestor_ids: ancestors,
            parent_id: target,
            specify_parent_id: true,
          },
        });
        this.shareStatus(data);
        const task = jStr(data, 'restore_task_id');
        requireThat(task, 'PikPak 未返回转存任务，请刷新目标目录确认');
        let complete = false;
        for (let attempt = 0; attempt < 60; attempt++) {
          const status = await this.call(session, 'GET', `/drive/v1/tasks/${pikpakId(task)}`);
          const phase = jStr(status, 'phase');
          if (phase === 'PHASE_TYPE_COMPLETE') {
            complete = true;
            break;
          }
          requireThat(
            !['PHASE_TYPE_ERROR', 'PHASE_TYPE_CANCELED'].includes(phase),
            'PikPak 转存失败，请检查容量或分享状态',
          );
          await sleep(1000);
        }
        requireThat(complete, 'PikPak 转存仍在处理中，请稍后查看网盘');
      }
    }
  }

  // ───────── 取链（pikpak.dart:730 download / 613 deleteTemporaryFolder） ─────────

  /**
   * 分享取链：建临时目录 → 先登记清理 → 转存 → 轮询 → 取链；失败立即清理。
   * @param {import('../core/token_session').TokenSession} session @param {any} share @param {any} file
   */
  async download(session, share, file) {
    let id = file.id;
    let cleanup = null;
    if (share.mode === 'share') {
      const directory = await this.folder(session, '', `AsterLink临时转存_${newId()}`);
      const record = {
        drive: 'pikpak',
        args: {
          folderId: directory.id,
          name: directory.name,
          credential: { ...session.credential },
        },
      };
      record.token = this.stageCleanup(record) ?? undefined;
      cleanup = record;
      try {
        await this.restore(session, share, [file], directory.id);
        let copied = [];
        for (let attempt = 0; attempt < 8; attempt++) {
          copied = (await this.personalListIn(session, directory.id)).filter(
            (item) => !item.isDirectory && item.name === file.name && item.size === file.size,
          );
          if (copied.length) break;
          await sleep(750);
        }
        requireThat(copied.length === 1, 'PikPak 转存后的文件尚未就绪，请稍后重试');
        id = copied[0].id;
      } catch (e) {
        try {
          await this.executeCleanup(cleanup);
        } catch {
          /* 已登记的清理会在下一个安全时机重试 */
        }
        throw e;
      }
    }
    const data = await this.call(session, 'GET', `/drive/v1/files/${pikpakId(id)}`, {
      params: { thumbnail_size: 'SIZE_SMALL' },
    });
    const url = ifEmpty(jStr(jObj(jObj(data, 'links'), 'application/octet-stream'), 'url'), jStr(data, 'web_content_link'));
    requireThat(
      file.size <= 0 || jInt(data, 'size', file.size) === file.size,
      'PikPak 返回的文件大小与所选文件不一致',
    );
    return {
      url: checkedCloudUrl(url, 'PikPak 尚未生成下载地址，请稍后重试或检查账号权益'),
      fileName: file.name,
      expectedSize: jInt(data, 'size', file.size),
      checksumType: null,
      checksumValue: null,
      headers: { 'User-Agent': UA_ANDROID },
      guestDownload: false,
      expiresAt: null,
      cleanupToken: cleanup?.token ?? null,
    };
  }

  /**
   * B 形态清理执行器：服务层调 drivers.pikpak.runCleanup(args)（对应 deleteTemporaryFolder）。
   * @param {{folderId?: string, name?: string, credential?: Record<string, any>}} [args]
   */
  async runCleanup(args = {}) {
    if (!args.folderId) return;
    const session = await this.session(args.credential ?? {});
    const folders = await this.personalListIn(session, '');
    const folder = folders.find((item) => item.id === args.folderId) ?? null;
    if (!folder) return;
    requireThat(folder.isDirectory && folder.name === args.name, 'PikPak 临时目录已变化，停止清理');
    await this.call(session, 'DELETE', `/drive/v1/files/${pikpakId(args.folderId)}`);
  }

  // ───────── 服务接口 ─────────

  /**
   * 分享解析（pikpak.dart:419 openShare）：匿名可用。
   * @param {{url: string, password?: string, auth?: Record<string, any>|null}} args
   */
  async shareResolve({ url, password = '', auth = null }) {
    const id = this.shareId(url);
    const code = password || pikpakCode(url) || '';
    requireThat(id, '无法识别 PikPak 分享链接');
    const metadata = {
      shareId: id,
      code,
      deviceId: newId().replaceAll('-', ''),
    };
    const draft = { mode: 'share', title: 'PikPak 分享', rootId: '', metadata };
    const data = await this.shareRead(draft, { opening: true, credential: auth });
    requireThat(jStr(data, 'pass_code_token'), 'PikPak 未返回分享访问凭据');
    const share = {
      mode: 'share',
      title: ifEmpty(jStr(data, 'title'), 'PikPak 分享'),
      rootId: '',
      metadata: { ...metadata, passCodeToken: jStr(data, 'pass_code_token') },
      sourceLink: { url, shareId: id, passcode: code },
    };
    const { files } = await this.list(share, share.rootId, auth);
    return { share, files, authPatch: {} };
  }

  /** @param {{share: any, parent?: string, auth?: Record<string, any>|null}} args */
  async shareList({ share, parent = '', auth = null }) {
    return this.list(share, parent || share.rootId, auth);
  }

  /** @param {{share: any, file: any, auth?: Record<string, any>|null, forPlayback?: boolean}} args */
  async shareFileUrl({ share, file, auth }) {
    requireThat(!file.isDirectory, '请选择 PikPak 文件');
    if (auth == null) throw new LoginRequired('请先登录 PikPak，分享文件需转存后下载');
    const before = { ...auth };
    const session = await this.session(auth);
    const spec = await this.download(session, share, file);
    return { ...spec, authPatch: changedKeys(before, session.credential) };
  }

  /** @param {{parent?: string, auth?: Record<string, any>|null}} args */
  async personalList({ parent = '', auth }) {
    if (auth == null) throw new LoginRequired('请先登录 PikPak');
    const before = { ...auth };
    const session = await this.session(auth);
    // 服务层把 parent 缺省视为 '0'；PikPak 的根目录 id 是空串（wenxi openPersonal rootId=''）
    const root = !parent || parent === '0' ? '' : String(parent);
    const files = await this.personalListIn(session, root);
    return { files, authPatch: changedKeys(before, session.credential) };
  }

  /** @param {{file: any, auth?: Record<string, any>|null, forPlayback?: boolean}} args */
  async personalFileUrl({ file, auth }) {
    requireThat(!file.isDirectory, '请选择 PikPak 文件');
    if (auth == null) throw new LoginRequired('请先登录 PikPak，分享文件需转存后下载');
    const before = { ...auth };
    const session = await this.session(auth);
    const spec = await this.download(session, { mode: 'personal', rootId: '', metadata: {} }, file);
    return { ...spec, authPatch: changedKeys(before, session.credential) };
  }

  /** @param {{item: {url: string, password?: string}}} _args PikPak 没有 wenxi 探针 */
  async check(_args) {
    return 'unsupported';
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录 PikPak', web: this.webLogin() };
      case 'token':
        return this.done(this.candidate(String(input.raw ?? '')));
      case 'password': {
        const username = String(input.username ?? '').trim();
        const password = String(input.password ?? '');
        if (!username || !password) {
          return { kind: 'password', message: '请输入 PikPak 账号和密码' };
        }
        data.username = username;
        data.password = password;
        return this.passwordLogin(input, data);
      }
      default:
        throw new AppError(`PikPak 不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web':
        return this.finishWeb(input, data);
      case 'password':
        return this.passwordLogin(input, data);
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  /** 账号密码登录（pikpak.dart:194 password）。 @param {any} input @param {Record<string, any>} data */
  async passwordLogin(input, data) {
    const username = String(input?.username ?? data.username ?? '').trim();
    const password = String(input?.password ?? data.password ?? '');
    requireThat(username && password, '请输入 PikPak 账号和密码');
    const device = newId().replaceAll('-', '');
    const captcha = await this.captcha(device, `POST:${USER_API}/v1/auth/signin`, { username });
    const result = this.checked(
      await this.raw(null, 'POST', `${USER_API}/v1/auth/signin`, device, {
        body: {
          client_id: CLIENT_ID,
          client_secret: SECRET,
          grant_type: 'password',
          username,
          password,
          captcha_token: captcha,
        },
      }),
    );
    const session = this.sessions.open({ deviceId: device, username }, { candidate: true });
    await this.sessions.update(session, {
      ...this.sessions.refreshedFields(session, result),
      captchaToken: captcha,
      authType: 'webToken',
    });
    const account = await this.account(session);
    data.credentials = session.credential;
    return { kind: 'done', credentials: session.credential, account };
  }

  /** @param {any} input @param {Record<string, any>} data */
  async finishWeb(input, data) {
    const wr = input?.webResult ?? {};
    const value = typeof wr.value === 'string' ? wr.value : '';
    const fields = webTokens.fields('pikpak', value);
    if (!Object.keys(fields).length) {
      return { kind: 'web', message: '请在网页中登录 PikPak', web: this.webLogin() };
    }
    data.fields = fields;
    return this.done(this.browserUa.bindCredential('pikpak', fields));
  }

  /** @param {Record<string, any>} credential */
  async done(credential) {
    const result = await this.authenticate(credential);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── probe ─────────

  /** @param {{auth: Record<string, any>|null}} args */
  async probe({ auth }) {
    if (auth == null) throw new LoginRequired('请先登录 PikPak');
    const before = { ...auth };
    const session = await this.session(auth);
    const account = await this.account(session);
    return { ok: true, account, authPatch: changedKeys(before, session.credential) };
  }
}

module.exports = {
  PikPakDriver,
  API,
  USER_API,
  CLIENT_ID,
  SECRET,
  UA_ANDROID,
  DESKTOP_UA,
  WEB_CLIENT_ID,
  WEB_VERSION,
  WEB_TIMESTAMP,
  SALTS,
  WEB_SALTS,
  READ_SCRIPT,
  pikpakId,
  pikpakCode,
};
