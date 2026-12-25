'use strict';
// 阿里云盘驱动。协议在 aliyun_protocol.js，本文件做登录状态机与服务接口适配。
// 登录移植自 wenxi lib/domain/auth.dart 的 WebLoginTarget.targets[aliyun] 与
// LoginCredentials.plausible / candidate / normalize（WebTokens 分支）；分享有效性
// 检测移植自 lib/data/resource_link_probe.dart 的 _aliyun。
// 登录 step 形态：
//   {kind:'web',  web:{…}}               → 服务层转 409 need_web，壳开 WebView 读 localStorage.token
//   {kind:'done', credentials, account}  → 完成

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, ifEmpty } = require('../core/json');
const { passcodeFromUrl, embeddedCode } = require('../core/links');
const webTokens = require('../core/web_tokens');
const probe = require('../core/probe');
const { AliyunProtocol, parseShareLink, API, WEB, FAST_TRANSFER_CANARY } = require('./aliyun_protocol');

const DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ';
const WEB_UA = `${DESKTOP}Chrome/131.0.0.0 Safari/537.36`;
const HINT = '请粘贴阿里云盘网页登录的 token JSON 或 refresh_token';

class AliyunDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.base = new AliyunProtocol(deps);
    this.now = deps.now ?? Date.now;
  }

  meta() {
    return {
      id: 'aliyun',
      label: '阿里云盘',
      version: '0.1.0',
      loginModes: ['web', 'token'],
      supportsShare: true,
      // 分享解析与列目录游客可用；下载/播放必须登录且必须转存
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/aliyun.dart',
          'lib/data/providers/aliyun_signature.dart',
          'lib/data/providers/aliyun_playback.dart',
          'lib/domain/aliyun_share.dart',
          'lib/domain/aliyun_web_password.dart',
          'lib/domain/auth.dart',
          'lib/domain/web_tokens.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[aliyun]，auth.dart:898-905）。 */
  webLogin() {
    return {
      url: 'https://www.alipan.com/drive',
      allowedHosts: ['www.alipan.com', 'auth.aliyundrive.com'],
      capture: 'localStorage',
      cookieDomains: ['https://www.alipan.com', 'https://auth.aliyundrive.com'],
      storageOrigins: ['https://www.alipan.com'],
      storageKeys: ['token'],
      userAgent: WEB_UA,
      desktopMode: true,
      clearCookieDomains: [],
    };
  }

  plausible(raw) {
    return Object.keys(this.fieldsOf(raw)).length > 0;
  }

  normalize(raw) {
    const value = String(raw ?? '').trim();
    requireThat(this.plausible(value), HINT);
    return value;
  }

  /**
   * WebTokens.fields('aliyun', raw) + 裸 refresh_token 兜底。
   * core/web_tokens.js 对「非 JSON、非引号包裹」的原文在 JSON.parse 早退分支直接返回空，
   * 而 wenxi 只在原文以引号开头时才尝试解码——裸 refresh_token 是 wenxi 明确支持的形态。
   */
  fieldsOf(raw) {
    const value = String(raw ?? '').trim();
    const fields = webTokens.fields('aliyun', value);
    if (Object.keys(fields).length) return fields;
    const bare = value.replace(/^Bearer\s+/i, '');
    if (value && !value.startsWith('"') && !value.startsWith('{') && webTokens.validToken(bare)) {
      return { primary: bare, refreshToken: bare, authType: 'webToken' };
    }
    return {};
  }

  /** 直填凭据 → 凭据字段（LoginCredentials.candidate 的 aliyun 分支）。 */
  candidate(raw) {
    return this.fieldsOf(this.normalize(raw));
  }

  /** @param {string} url */
  shareId(url) {
    return shareIdOf(url);
  }

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录阿里云盘', web: this.webLogin() };
      case 'token':
        return this.done(this.candidate(input.raw ?? ''), input);
      default:
        throw new AppError(`阿里云盘不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (data.mode !== 'web') {
      throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
    const raw = input?.webResult?.storage?.token ?? input?.webResult?.value ?? '';
    if (typeof raw !== 'string' || !raw.trim() || !this.plausible(raw)) {
      return { kind: 'web', message: '请在网页中登录阿里云盘', web: this.webLogin() };
    }
    return this.done(this.fieldsOf(raw), input);
  }

  /** 用新凭据打一次账号接口；绑定池内 UA（CloudBrowserUa.bindCredential）。 */
  async done(fieldsData, input = {}) {
    const fields = { ...fieldsData, ...this.base.bindUserAgent(fieldsData) };
    const session = await this.base.sessionOf(fields);
    const account = await this.base.account(session);
    return { kind: 'done', credentials: session.credential, account };
  }

  // ───────── 服务接口 ─────────

  /** @param {Record<string, any>} before @param {Record<string, any>} sessionCredential */
  changedKeys(before, sessionCredential) {
    const patch = this.base.userAgentPatch(before);
    for (const [k, v] of Object.entries(sessionCredential ?? {})) {
      if (before?.[k] !== v) patch[k] = v;
    }
    return patch;
  }

  async probe({ auth }) {
    const session = await this.base.sessionOf(auth);
    const account = await this.base.account(session);
    return { ok: true, account, authPatch: this.changedKeys(auth, session.credential) };
  }

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget((p) => this.checkIn(p, item));
  }

  /**wenxi _aliyun 探针（resource_link_probe.dart:392-437），匿名。 */
  async checkIn(http0, item) {
    const route = parseShareLink(item.url);
    if (!route) return probe.STATE.UNKNOWN;
    const headers = {
      Origin: WEB,
      Referer: `${WEB}/`,
      'x-canary': route.fastTransfer ? FAST_TRANSFER_CANARY : 'client=web,app=share,version=v2.3.1',
    };
    if (route.fastTransfer) {
      const info = await http0.json(`${API}/adrive/v1/share/getByAnonymous`, { body: { share_id: route.id }, headers });
      const error = probe.error(info);
      if (error) return error;
      if (jStr(info, 'share_id') !== route.id) return probe.STATE.UNKNOWN;
      return probe.files(info.preview_file_list);
    }
    const token = await http0.json(`${API}/v2/share_link/get_share_token`, {
      body: { share_id: route.id, share_pwd: item.password ?? '' },
      headers,
    });
    let error = probe.error(token);
    if (error) return error;
    if (!jStr(token, 'share_token')) return probe.STATE.UNKNOWN;
    const files = await http0.json(`${API}/adrive/v2/file/list_by_share`, {
      body: {
        share_id: route.id,
        parent_file_id: 'root',
        limit: 1,
        order_by: 'name',
        order_direction: 'ASC',
      },
      headers: { ...headers, 'X-Share-Token': jStr(token, 'share_token') },
    });
    error = probe.error(files);
    return error ?? probe.files(files.items);
  }

  async shareResolve({ url, password = '', auth = null }) {
    // wenxi links.dart:344-356：主 query 码 → hash 路由 query 码 → raw 码兜底
    const link = { url, shareId: this.shareId(url), passcode: password || passcodeFromUrl(url) || embeddedCode(url) || undefined };
    requireThat(link.shareId, '阿里分享链接无效');
    const share = await this.base.openShare(link, auth);
    const files = await this.listShare(share, share.rootId);
    return { share, files, authPatch: {} };
  }

  async shareList({ share, parent = '', auth = null }) {
    const files = await this.listShare(share, parent || share.rootId);
    return { files, authPatch: this.authPatch(auth) };
  }

  /**wenxi list()（aliyun.dart:827-855）：快传返回整包占位，普通分享按 share token 列。 */
  async listShare(share, parentId) {
    if (AliyunProtocol.isFastTransfer(share)) {
      requireThat(parentId === share.rootId, '快传文件需先转存到网盘，再打开查看');
      const data = await this.base.fastTransferInfo(jStr(share.metadata, 'shareId'));
      return [
        {
          id: `aliyun-fast-transfer:${jStr(share.metadata, 'shareId')}`,
          name: ifEmpty(jStr(data, 'name'), '阿里云盘快传'),
          displayName: null,
          isDirectory: true,
          size: 0,
          parentId: share.rootId,
          token: '',
          modifiedAt: '',
          thumbnailUrl: '',
          hashType: null,
          hashValue: null,
        },
      ];
    }
    const shareToken = await this.base.shareTokenOf(share);
    return this.base.list(parentId, { shareId: jStr(share.metadata, 'shareId'), shareToken });
  }

  /** 取链：wenxi playback() / download()。分享必须登录且转存；个人盘走对应直链。 */
  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    const session = auth ? await this.base.sessionOf(auth) : null;
    const spec = forPlayback
      ? await this.base.playback(share, file, auth, session)
      : await this.base.download(share, file, auth, session);
    return specOut(spec, this.authPatch(auth, session));
  }

  /** 个人盘列目录（wenxi openPersonal + list）：root 固定 'root'，'0' 视为根。 */
  async personalList({ parent = 'root', auth }) {
    if (!auth) throw new LoginRequired('请先登录阿里云盘');
    const share = await this.base.openPersonal(auth);
    const parentId = !parent || parent === '0' ? 'root' : parent;
    const session = await this.base.sessionOf(auth);
    const files = await this.base.list(parentId, { session, drive: this.base.driveOf(share, session) });
    return { files, authPatch: this.authPatch(auth, session) };
  }

  async personalFileUrl({ file, auth, forPlayback = true }) {
    if (!auth) throw new LoginRequired('请先登录阿里云盘');
    const share = await this.base.openPersonal(auth);
    const session = await this.base.sessionOf(auth);
    const spec = forPlayback
      ? await this.base.playback(share, file, auth, session)
      : await this.base.download(share, file, auth, session);
    return specOut(spec, this.authPatch(auth, session));
  }

  authPatch(auth, session) {
    if (!session) return this.base.userAgentPatch(auth);
    return this.changedKeys(auth, session.credential);
  }

  /** 临时目录清理（契约 §六 B 形态）：校验目录名与归属后进回收站。 */
  async runCleanup(args) {
    await this.base.deleteTemporaryFolder(args);
  }
}

/** wenxi LinkParser.shareId 的 aliyun 分支（aliyun_share.dart parse）。 */
function shareIdOf(url) {
  const route = parseShareLink(url);
  return route ? route.id : null;
}

/** spec + 会话 → 对外取链结果。 */
function specOut(spec, authPatch) {
  return {
    url: spec.url,
    headers: spec.headers,
    fileName: spec.fileName ?? null,
    expectedSize: spec.expectedSize ?? null,
    checksumType: spec.checksumType ?? null,
    checksumValue: spec.checksumValue ?? null,
    guestDownload: false,
    expiresAt: spec.expiresAt ?? null,
    cleanupToken: spec.cleanupToken ?? null,
    authPatch,
  };
}

module.exports = { AliyunDriver };
