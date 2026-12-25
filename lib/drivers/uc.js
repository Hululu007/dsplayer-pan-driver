'use strict';
// UC 网盘驱动。协议与夸克同族，实现在 quark_uc.js；本文件做登录与服务接口适配。
// 网页登录目标移植自 wenxi lib/domain/auth.dart 的 WebLoginTarget.targets[uc]。
// 本期未移植（B2 补）：UC TV 扫码授权（uc_tv_protocol.dart）、网页可播放版本下载（uc.dart downloadPlayable）。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { passcodeFromUrl } = require('../core/links');
const probe = require('../core/probe');
const { QuarkUcDriver } = require('./quark_uc');

const DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ';

class UcDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.base = new QuarkUcDriver('uc', deps);
  }

  meta() {
    return {
      id: 'uc',
      label: 'UC 网盘',
      version: '0.1.0',
      loginModes: ['web', 'cookie'],
      supportsShare: true,
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/quark_uc.dart',
          'lib/data/providers/cookie_cloud.dart',
          'lib/data/providers/uc.dart（仅 UA 常量）',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  webLogin() {
    return {
      url: 'https://drive.uc.cn/',
      allowedHosts: ['drive.uc.cn'],
      capture: 'cookie',
      cookieDomains: ['https://drive.uc.cn'],
      clearCookieDomains: [],
      userAgent: `${DESKTOP}Chrome/120.0.0.0 Safari/537.36`,
      desktopMode: true,
      readyWhen: { type: 'cookie_has', names: ['__pus', '__puus'] },
    };
  }

  normalize(raw) {
    return this.base.normalize(raw);
  }

  plausible(raw) {
    return this.base.plausible(raw);
  }

  shareId(url) {
    return this.base.shareId(url);
  }

  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录 UC 网盘', web: this.webLogin() };
      case 'cookie':
        return this.done({ primary: this.normalize(input.raw ?? '') });
      default:
        throw new AppError(`UC 不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  async loginPoll({ input = {} }) {
    const raw = input?.webResult?.cookies ?? '';
    if (typeof raw !== 'string' || !raw.trim()) {
      return { kind: 'web', message: '请在网页中登录 UC 网盘', web: this.webLogin() };
    }
    return this.done({ primary: this.normalize(raw) });
  }

  async done(credentials) {
    const result = await this.base.authenticate(credentials);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  async probe({ auth }) {
    const result = await this.base.authenticate(auth);
    const patch = {};
    for (const [k, v] of Object.entries(result.credentials)) if (auth?.[k] !== v) patch[k] = v;
    return { ok: true, account: result.account, authPatch: patch };
  }

  async check({ item }) {
    return probe.withBudget((p) => this.base.checkIn(p, item));
  }

  async shareResolve({ url, password = '', auth = null }) {
    const link = { url, shareId: this.shareId(url), passcode: password || passcodeFromUrl(url) || undefined };
    requireThat(link.shareId, '不是 UC 网盘分享链接');
    return this.base.run(auth, '', async (session) => {
      const share = await this.base.openShareIn(session, link, auth);
      const files = await this.base.listIn(share, share.rootId, auth);
      return { share, files, authPatch: this.base.authPatch(session) };
    });
  }

  async shareList({ share, parent = '', auth = null }) {
    return this.base.run(auth, share.metadata.cookie, async (session) => {
      const files = await this.base.list(share, parent || share.rootId, auth);
      return { files, authPatch: this.base.authPatch(session) };
    });
  }

  /**
   * forPlayback=true 走 wenxi 的 playback()（分享必须登录、转存后取链）；
   * forPlayback=false 走 wenxi UC 覆写的 download()（uc.dart:208-258）：账号转存
   * 优先（「Saved accounts always take priority」——避免游客接口限流拖累已登录
   * 用户），失败且游客直链可恢复才试游客路线，两路失败保留账号侧错误。
   */
  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    return this.base.run(auth, share.metadata.cookie, async (session) => {
      const spec = forPlayback
        ? await this.base.prepare(share, file, auth, { forPlayback: true })
        : await this.ucDownload(share, file, auth);
      return {
        url: spec.url,
        headers: spec.headers,
        fileName: spec.fileName ?? null,
        expectedSize: spec.expectedSize ?? null,
        checksumType: spec.checksumType ?? null,
        checksumValue: spec.checksumValue ?? null,
        guestDownload: spec.guestDownload === true,
        expiresAt: null,
        cleanupToken: spec.cleanup?.token ?? null,
        authPatch: this.base.authPatch(session),
      };
    });
  }

  /** wenxi uc.dart download() 的取链分支（TV 授权段未移植，走 web 路线）。 */
  async ucDownload(share, file, auth) {
    if (auth == null) {
      const guest = await this.base.tryShareDownload(share, file, null);
      if (guest) return guest;
      throw new LoginRequired('UC 此文件不支持游客下载，请登录后重试');
    }
    try {
      return await this.base.prepare(share, file, auth, { forPlayback: false });
    } catch (e) {
      // 账号路线失败后的游客恢复（wenxi _guestDownload）；恢复失败保留账号错误
      const guest = await this.base.tryShareDownload(share, file, null).catch(() => null);
      if (guest) return guest;
      throw e;
    }
  }

  async personalList({ parent = '0', auth }) {
    const share = { mode: 'personal', rootId: '0', metadata: { cookie: auth?.primary ?? '' } };
    return this.shareList({ share, parent, auth });
  }

  async personalFileUrl({ file, auth, forPlayback = false }) {
    const share = { mode: 'personal', rootId: '0', metadata: { cookie: auth?.primary ?? '' } };
    return this.shareFileUrl({ share, file, auth, forPlayback });
  }
}

module.exports = { UcDriver };
