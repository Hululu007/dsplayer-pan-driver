'use strict';
// 115 网盘驱动。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/pan115.dart        Pan115Connector（校验/分享/列表/取链）
//   lib/data/providers/pan115_crypto.dart m115 线协议（见 pan115_crypto.js）
//   lib/domain/auth.dart                  WebLoginTarget.targets[pan115] / plausible / hint
//   lib/data/resource_link_probe.dart     _pan115（分享有效性检测，匿名）
// 分享解析与下载都必须登录（_headers 对空凭据直接判「请先登录 115 网盘」）。
// 主 Cookie 不刷新；下载授权的 acw_tc* Cookie 只附加到直链请求，绝不把 UID/CID/SEID 发给 CDN。
// 未移植：上传（sampleinitupload/OSS）、删除/移动/重命名/建分享。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, jBool, ifEmpty, query, form } = require('../core/json');
const http = require('../core/http');
const { CloudBrowserUa } = require('../core/ua_pool');
const probe = require('../core/probe');
const { pathId } = require('../core/links');
const { cookiePairs, CONTROL } = require('../core/credentials');
const { checkedCloudUrl, cloudChecksum } = require('../core/token_session');
const { parseSetCookie } = require('../core/cookie_jar');
const { Pan115Cipher } = require('./pan115_crypto');

const API = 'https://webapi.115.com';
const DESKTOP_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const SHARE_UA = `${DESKTOP_UA} 115Browser/27.0.5.7`;
const HINT = '请粘贴 115 登录后的完整 Cookie，需包含 UID、CID 和 SEID';
const HOSTS = ['115.com', '115cdn.com', '115sha1.com'];

class Pan115Driver {
  /**
   * @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function,
   *          cipherFactory?: () => Pan115Cipher}} [deps] cipherFactory 同 wenxi
   *   Pan115Connector 的同名参数（测试注入用）。
   */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanup = deps.runCleanup ?? (async () => undefined);
    this.cipherFactory = deps.cipherFactory ?? (() => new Pan115Cipher());
    this.cloudUa = new CloudBrowserUa();
  }

  meta() {
    return {
      id: '115',
      label: '115 网盘',
      version: '0.1.0',
      loginModes: ['web', 'cookie'],
      supportsShare: true,
      shareRequiresAccount: true,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/pan115.dart',
          'lib/data/providers/pan115_crypto.dart',
          'lib/domain/auth.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[pan115]，auth.dart:831-840）。 */
  webLogin() {
    return {
      url: 'https://115.com/?cid=0&offset=0&tab=&mode=wangpan',
      allowedHosts: ['115.com', 'webapi.115.com', 'passport.115.com', 'my.115.com'],
      capture: 'cookie',
      cookieDomains: ['https://115.com', 'https://webapi.115.com', 'https://passport.115.com'],
      clearCookieDomains: ['https://passportapi.115.com', 'https://qrcodeapi.115.com', 'https://my.115.com'],
      userAgent: DESKTOP_UA,
      desktopMode: true,
      readyWhen: { type: 'cookie_has', names: ['UID', 'CID', 'SEID'] },
    };
  }

  // ───────── 凭据（auth.dart:344-390 / 402-451 / 502）─────────

  plausible(raw) {
    const cookie = String(raw ?? '');
    if (!cookie.trim() || CONTROL.test(cookie)) return false;
    const p = cookiePairs(cookie);
    return ['UID', 'CID', 'SEID'].every((k) => k in p);
  }

  normalize(raw) {
    const value = String(raw ?? '')
      .trim()
      .replace(/^Cookie:/i, '')
      .trim();
    requireThat(this.plausible(value), HINT);
    return value;
  }

  shareId(url) {
    let uri = null;
    try {
      uri = new URL(url);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
    const host = uri.hostname.toLowerCase().replace(/^www\./, '');
    if (!HOSTS.some((h) => host === h || host.endsWith(`.${h}`))) return null;
    return pathId(url, '/s/([A-Za-z0-9]+)');
  }

  // ───────── 请求（pan115.dart:25-110）─────────

  /** @param {Record<string, any>|null} credential */
  headers(credential) {
    if (!credential || !this.plausible(credential.primary)) {
      throw new LoginRequired('请先登录 115 网盘');
    }
    return {
      'User-Agent': DESKTOP_UA,
      Referer: 'https://115.com/',
      Cookie: credential.primary,
    };
  }

  /** @param {import('../core/http').HttpResult} response */
  checked(response) {
    if (response.status === 401) {
      throw new LoginRequired('115 登录已失效，请重新网页登录');
    }
    requireThat(response.successful, `115 请求失败（HTTP ${response.status}），请稍后重试`);
    let data;
    try {
      data = response.json;
    } catch {
      throw new AppError('115 返回了验证页面，请在网页登录中完成验证后重试');
    }
    const code = jInt(data, 'errno', jInt(data, 'errNo', jInt(data, 'code')));
    const message = ifEmpty(ifEmpty(jStr(data, 'error'), jStr(data, 'errmsg')), jStr(data, 'message'));
    if (
      [99, 401, 990001].includes(code) ||
      (!jBool(data, 'state') && /未登录|请.*登录|登录.*失效/.test(message))
    ) {
      throw new LoginRequired('115 登录已失效，请重新网页登录');
    }
    if (!jBool(data, 'state')) {
      if (code === 4100001 || message.includes('同意分享协议')) {
        throw new AppError('请先在 115 官网同意分享协议，再返回创建分享');
      }
      if (/提取码|访问码|密码|口令/.test(message)) {
        throw new AppError('115 提取码错误或缺失，请检查后重试');
      }
      if (/取消|过期|不存在/.test(message)) {
        throw new AppError('115 文件或分享已失效，请刷新或重新获取分享链接');
      }
      if (/频繁|验证|风控/.test(message)) {
        throw new AppError('115 请求受限，请稍后重试或在官方网页完成验证');
      }
    }
    requireThat(jBool(data, 'state'), `115 请求未成功（${code}），请检查登录状态、提取码或官方网页中的限制提示`);
    return data;
  }

  /**
   * @param {string} url @param {Record<string, any>|null} credential
   * @param {{body?: Record<string, any>, params?: Record<string, any>, userAgent?: string}} [options]
   */
  async request(url, credential, { body, params = {}, userAgent } = {}) {
    const headers = this.headers(credential);
    const method = body == null ? 'GET' : 'POST';
    const target = Object.keys(params).length ? query(url, params) : url;
    const { response } = await this.cloudUa.send(
      'pan115',
      method,
      target,
      { ...headers, 'User-Agent': userAgent ?? DESKTOP_UA },
      (address, sent) =>
        http.request(method, address, {
          body: body == null ? undefined : form(body),
          headers: sent,
          contentType: body == null ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
          followRedirects: false,
        }),
      { credential, read: method === 'GET' },
    );
    return response;
  }

  /** @param {string} path @param {Record<string, any>|null} credential @param {{body?, params?}} [options] */
  async call(path, credential, options = {}) {
    const base = path === '/share/snap' ? 'https://115cdn.com/webapi' + path : `${API}${path}`;
    return this.checked(await this.request(base, credential, options));
  }

  // ───────── 账号（pan115.dart:112-158）─────────

  async accountOf(credential) {
    const user = jObj(this.checked(await this.request('https://my.115.com/?ct=ajax&ac=nav', credential)), 'data');
    const uid = jStr(user, 'user_id');
    requireThat(/^\d+$/.test(uid), '115 未返回账号身份，请重新登录');
    const cookieUid = String(cookiePairs(credential.primary).UID ?? '').split('_')[0];
    requireThat(uid === cookieUid, '115 返回的账号与当前登录不一致，请重新登录');
    const info = jObj(jObj(await this.call('/files/index_info', credential), 'data'), 'space_info');
    const bytes = (key) => {
      const raw = jObj(info, key).size;
      const value = Number(raw);
      requireThat(Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER, '115 容量信息无效');
      return Math.trunc(value);
    };
    return {
      uid,
      name: ifEmpty(ifEmpty(jStr(user, 'user_name'), jStr(user, 'nick_name')), `115 用户 ${uid}`),
      used: bytes('all_use'),
      total: bytes('all_total'),
    };
  }

  async authenticate(credential) {
    const account = await this.accountOf(credential);
    return {
      credentials: {
        ...credential,
        userId: account.uid,
        nickname: account.name,
        browserUserAgent: this.cloudUa.selected('pan115', credential),
      },
      account: { name: account.name, used: account.used, total: account.total },
    };
  }

  /** @param {Record<string, any>|null} auth */
  uaPatch(auth) {
    if (!auth) return {};
    const selected = this.cloudUa.selected('pan115', auth);
    return selected !== auth.browserUserAgent ? { browserUserAgent: selected } : {};
  }

  // ───────── 列表（pan115.dart:174-306）─────────

  /** @param {string} value */
  idOf(value) {
    requireThat(/^\d+$/.test(String(value ?? '')), '115 文件或目录标识无效');
    return String(value);
  }

  shareParams(session) {
    const shareCode = String(session.metadata.shareCode ?? '');
    requireThat(
      session.mode === 'share' && /^[A-Za-z0-9]+$/.test(shareCode),
      '115 分享信息已失效，请重新解析',
    );
    return { share_code: shareCode, receive_code: String(session.metadata.receiveCode ?? '') };
  }

  /** @param {Record<string, any>} j @param {string} parent */
  fileOf(j, parent) {
    const folder = !jStr(j, 'fid') && !jStr(j, 'file_id');
    const id = this.idOf(folder ? ifEmpty(jStr(j, 'cid'), jStr(j, 'category_id')) : ifEmpty(jStr(j, 'fid'), jStr(j, 'file_id')));
    const name = ifEmpty(ifEmpty(jStr(j, 'n'), jStr(j, 'file_name')), jStr(j, 'category_name'));
    requireThat(name.length > 0, '115 文件信息不完整');
    const [type, hash] = cloudChecksum('sha1', ifEmpty(jStr(j, 'sha'), jStr(j, 'sha1')));
    return {
      id,
      name,
      displayName: null,
      size: jInt(j, 's', jInt(j, 'file_size')),
      isDirectory: folder,
      parentId: parent,
      token: ifEmpty(jStr(j, 'pc'), jStr(j, 'pick_code')),
      modifiedAt: ifEmpty(jStr(j, 't'), jStr(j, 'user_ptime')),
      thumbnailUrl: '',
      hashType: type,
      hashValue: hash,
    };
  }

  /**
   * @param {any} session @param {string} parentId @param {Record<string, any>|null} credential
   */
  async list(session, parentId, credential) {
    const parent = this.idOf(parentId);
    const share = session.mode === 'share';
    const files = [];
    const seen = new Set();
    let offset = 0;
    for (let page = 0; page < 10000; page++) {
      const response = await this.call(
        share ? '/share/snap' : '/files',
        credential,
        {
          params: {
            ...(share ? this.shareParams(session) : {}),
            cid: parent,
            offset,
            limit: 500,
            asc: 1,
            o: 'file_name',
            ...(share ? {} : { aid: 1, show_dir: 1, count_folders: 1, cur: 1, custom_order: 1 }),
          },
        },
      );
      const data = share ? jObj(response, 'data') : response;
      if (!share && 'cid' in data) {
        requireThat(jStr(data, 'cid') === parent, '115 返回了其他目录，请刷新后重试');
      }
      const listKey = share ? 'list' : 'data';
      requireThat(Array.isArray(data[listKey]), '115 文件列表格式异常，请稍后重试');
      const rows = data[listKey].filter((r) => r && typeof r === 'object' && !Array.isArray(r));
      const total = jInt(data, 'count', -1);
      requireThat(rows.length > 0 || total < 0 || offset >= total, '115 文件列表不完整，请稍后重试');
      if (rows.length === 0) return files;
      for (const row of rows) {
        const file = this.fileOf(row, parent);
        requireThat(!seen.has(`${file.isDirectory}:${file.id}`), '115 目录内容发生变化，请重新刷新');
        seen.add(`${file.isDirectory}:${file.id}`);
        files.push(file);
      }
      offset += rows.length;
      if (total >= 0 ? offset >= total : rows.length < 500) return files;
    }
    throw new AppError('115 目录内容过多，请进入子目录查看');
  }

  // ───────── 取链（pan115.dart:308-398）─────────

  /**
   * @param {any} session @param {any} file @param {Record<string, any>|null} credential
   */
  async downloadIn(session, file, credential) {
    requireThat(!file.isDirectory, '请选择文件下载');
    const share = session.mode === 'share';
    requireThat(share || /^[A-Za-z0-9]+$/.test(String(file.token ?? '')), '115 下载标识缺失，请刷新文件列表');
    const cipher = this.cipherFactory();
    const payload = share ? { ...this.shareParams(session), file_id: this.idOf(file.id) } : { pickcode: file.token };
    const response = await this.request('https://proapi.115.com/app/' + (share ? 'share' : 'chrome') + '/downurl', credential, {
      params: { t: Math.floor(this.now() / 1000) },
      body: { data: cipher.encode(payload) },
      userAgent: share ? SHARE_UA : DESKTOP_UA,
    });
    const decoded = cipher.decode(jStr(this.checked(response), 'data'));
    let info;
    if (share) {
      info = decoded;
      requireThat(ifEmpty(jStr(info, 'fid'), jStr(info, 'file_id')) === String(file.id), '115 返回了其他文件的下载信息');
    } else {
      info = decoded && typeof decoded === 'object' && !Array.isArray(decoded) ? decoded[String(file.id)] ?? {} : {};
      requireThat(
        info && typeof info === 'object' && (!jStr(info, 'pick_code') || jStr(info, 'pick_code') === String(file.token)),
        '115 返回的下载信息与所选文件不一致',
      );
    }
    requireThat(jInt(info, 'file_size', jInt(info, 'fs', -1)) === file.size, '115 返回的文件大小不一致，请刷新后重试');
    const url = checkedCloudUrl(jStr(jObj(info, 'url'), 'url'), '115 未返回可用下载地址，请检查官方网页中的下载权限');
    // 签名 URL 的 c 参数是并发连接数上限（pan115.dart:358-362）；本服务契约不带该字段，仅校验直链
    // 下载授权 Cookie 与账号 Cookie 分离：只带 acw_tc*，绝不把 UID/CID/SEID 发给 CDN（pan115.dart:363-379）
    const cookies = {};
    for (const raw of response.setCookies()) {
      let cookie;
      try {
        cookie = parseSetCookie(raw);
      } catch {
        continue;
      }
      if (cookie.name.startsWith('acw_tc') && !/[\r\n]/.test(cookie.value)) {
        cookies[cookie.name] = cookie.value;
      }
    }
    return {
      url,
      fileName: file.name,
      expectedSize: file.size,
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
      guestDownload: false,
      expiresAt: null,
      cleanupToken: null,
      headers: {
        'User-Agent': share ? SHARE_UA : DESKTOP_UA,
        Referer: 'https://115.com/',
        ...(Object.keys(cookies).length
          ? { Cookie: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join('; ') }
          : {}),
      },
      authPatch: this.uaPatch(credential),
    };
  }

  // ───────── 服务接口 ─────────

  /**
   * @param {{mode: string, input?: any, data: Record<string, any>}} ctx
   */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录 115 网盘', web: this.webLogin() };
      case 'cookie':
        return this.done(this.normalize(input.raw ?? ''));
      default:
        throw new AppError(`115 不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input?: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (data.mode !== 'web') throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    const raw = input?.webResult?.cookies ?? '';
    if (typeof raw !== 'string' || !this.plausible(raw)) {
      return { kind: 'web', message: '尚未检测到 115 登录 Cookie（需包含 UID、CID 和 SEID），请完成登录后重试', web: this.webLogin() };
    }
    return this.done(this.normalize(raw));
  }

  async done(primary) {
    const result = await this.authenticate({ primary });
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  async probe({ auth }) {
    const result = await this.authenticate(auth);
    return { ok: true, account: result.account, authPatch: this.uaPatch(auth) };
  }

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget(async (p) => {
      const shareId = this.shareId(item?.url ?? '');
      if (!shareId) return probe.STATE.UNSUPPORTED;
      if (!(item.password ?? '').trim()) return probe.STATE.LOCKED;
      const value = await p.json(
        query('https://115cdn.com/webapi/share/snap', {
          share_code: shareId,
          receive_code: item.password ?? '',
          offset: 0,
          limit: 1,
        }),
        { headers: { Referer: 'https://115cdn.com/', 'X-Requested-With': 'XMLHttpRequest' } },
      );
      if (!probe.flag(value.state)) {
        return probe.failure(jStr(value, 'errno', jStr(value, 'code')), probe.message(value));
      }
      if (jInt(value, '_probe_http_status') >= 400) return probe.STATE.UNKNOWN;
      return probe.files(jObj(value, 'data').list, new Set(['fid', 'cid', 'file_id', 'category_id']));
    });
  }

  async shareResolve({ url, password = '', auth = null }) {
    const shareCode = this.shareId(url);
    requireThat(shareCode, '115 分享链接无效');
    const session = {
      mode: 'share',
      title: '115 分享',
      rootId: '0',
      sourceLink: { url, shareId: shareCode, passcode: password || '' },
      metadata: { shareCode, receiveCode: password || '' },
    };
    // 打开分享先探一次（pan115.dart:300-304）
    await this.call('/share/snap', auth, { params: { ...this.shareParams(session), cid: 0, offset: 0, limit: 1 } });
    const files = await this.list(session, session.rootId, auth);
    return { share: session, files, authPatch: this.uaPatch(auth) };
  }

  async shareList({ share, parent = '0', auth }) {
    const files = await this.list(share, parent || share.rootId, auth);
    return { files, authPatch: this.uaPatch(auth) };
  }

  async shareFileUrl({ share, file, auth, forPlayback = true }) {
    void forPlayback;
    return this.downloadIn(share, file, auth);
  }

  async personalList({ parent = '0', auth }) {
    const session = { mode: 'personal', title: '115 网盘', rootId: '0', metadata: {} };
    return { files: await this.list(session, parent ?? '0', auth), authPatch: this.uaPatch(auth) };
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    void forPlayback;
    const session = { mode: 'personal', title: '115 网盘', rootId: '0', metadata: {} };
    return this.downloadIn(session, file, auth);
  }
}


module.exports = { Pan115Driver, Pan115Cipher };
