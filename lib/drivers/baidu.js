'use strict';
// 百度网盘驱动。协议在 baidu_protocol.js，登录桥脚本在 baidu_login.js。
// 登录移植自 wenxi：网页 Cookie 登录（auth.dart 的 WebLoginTarget.targets[baidu]，
// 判据 Cookie 含 BDUSS）与官方 SDK 短信 / 扫码登录（lib/domain/baidu_web_login.dart，
// baidu_login_panel.dart 的交互文案）；分享有效性检测移植自 lib/data/resource_link_probe.dart
// 的 _baidu。登录 step 形态：
//   {kind:'web',  web:{…}}               → 409 need_web（Cookie 采集 / 官方页桥命令）
//   {kind:'sms',  mobile, expiresAt}     → 壳收 6 位验证码后回传 input.code
//   {kind:'done', credentials, account}
// 短信 / 扫码登录的状态机靠「每轮返回新的 web 描述（不同 script）」推进：壳每次采集到
// webResult.value（桥返回码或状态快照）后回传 login/poll，驱动据此下发下一条桥命令。

const { AppError, requireThat } = require('../core/errors');
const { jStr, form, query, newId } = require('../core/json');
const { passcodeFromUrl } = require('../core/links');
const probe = require('../core/probe');
const login = require('./baidu_login');
const { BaiduProtocol, plausibleCookie, shareIdOf, WEB, isVideo } = require('./baidu_protocol');

const DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ';
// WebLoginTarget.targets[baidu]（auth.dart:862-867）
const WEB_UA = `${DESKTOP}Chrome/124.0.0.0 Safari/537.36`;
const HINT = 'Cookie 需包含非空的 BDUSS';
// wenxi _baiduAction 对非 started/ready 回复的统一文案
const NOT_READY = '百度登录尚未就绪或正在验证，请在官方页面继续，也可刷新后重试';
const SMS_TTL_MS = 600000;

class BaiduDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.base = new BaiduProtocol(deps);
    this.now = deps.now ?? Date.now;
  }

  meta() {
    return {
      id: 'baidu',
      label: '百度网盘',
      version: '0.1.0',
      loginModes: ['web', 'sms', 'qrcode', 'cookie'],
      supportsShare: true,
      // 分享解析与列目录游客可用；下载/播放必须登录（视频走 DLNA、文件走转存 + SAPI 取链）
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/baidu.dart',
          'lib/data/providers/baidu_app_client.dart',
          'lib/data/providers/baidu_local_preview.dart',
          'lib/data/providers/baidu_playback.dart',
          'lib/data/providers/baidu_download_resolver.dart',
          'lib/data/providers/baidu_resolved_link.dart',
          'lib/domain/baidu_web_login.dart',
          'lib/domain/auth.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[baidu]）。 */
  webLogin() {
    return {
      url: `${WEB}/`,
      allowedHosts: ['pan.baidu.com'],
      capture: 'cookie',
      cookieDomains: ['https://pan.baidu.com'],
      // wenxi 打开登录页前会清该平台 cookie（forgetWebLoginCookies），残留的
      // passport 半登录态会让官方页行为异常；这里清百度两个域（壳按域清，
      // 不全清——壳的 WebView cookie jar 与其他网页共享）
      clearCookieDomains: ['https://pan.baidu.com', 'https://passport.baidu.com'],
      userAgent: WEB_UA,
      desktopMode: true,
      // 窄屏下百度首页自适应良好，弹窗由 pageScript 压回可视区；不走壳的
      // 宽页面重适配（缩到一屏会让弹窗太小）
      wideViewport: false,
      // 壳采集页周期执行：把官方登录弹窗压回手机可视区（见 baidu_login.fitPopupSrc）
      pageScript: login.fitPopupSrc(),
      // 壳轮询到 BDUSS 即可结束采集
      readyWhen: { type: 'cookie_has', names: ['BDUSS'] },
    };
  }

  plausible(raw) {
    return plausibleCookie(String(raw ?? ''));
  }

  normalize(raw) {
    const value = String(raw ?? '').trim().replace(/^Cookie:/i, '').trim();
    requireThat(this.plausible(value), HINT);
    return value;
  }

  /** 直填凭据 → primary（LoginCredentials.candidate 的 baidu 分支不带 appId 时的形态）。 */
  candidate(raw) {
    return { primary: this.normalize(raw) };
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
        return { kind: 'web', message: '请在网页中登录百度网盘', web: this.webLogin() };
      case 'cookie':
        return this.done({ primary: this.normalize(input.raw ?? '') }, input);
      case 'sms': {
        const mobile = String(input.mobile ?? '').trim();
        requireThat(login.validMobile(mobile), '请输入正确的手机号');
        data.session = newId();
        data.mobile = mobile;
        data.stage = 'arming';
        return this.observeStep(data, '正在准备百度官方登录…');
      }
      case 'qrcode':
        data.session = newId();
        data.stage = 'qr-watch';
        return this.observeStep(data, '正在获取登录二维码…');
      default:
        throw new AppError(`百度网盘不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    if (!['web', 'sms', 'qrcode'].includes(data.mode)) {
      throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
    if (data.mode === 'web') return this.finishWeb(input);
    // 官方页一旦种下 BDUSS 即登录完成（wenxi 通用网页登录采集判据）
    const cookies = String(input?.webResult?.cookies ?? '');
    if (plausibleCookie(cookies)) {
      return this.done({ primary: this.normalize(cookies) }, input);
    }
    if (data.mode === 'qrcode') return this.pollQr(input, data);
    return this.pollSms(input, data);
  }

  /** @param {any} input */
  async finishWeb(input) {
    const raw = String(input?.webResult?.cookies ?? '');
    if (!plausibleCookie(raw)) {
      return { kind: 'web', message: '请在网页中登录百度网盘', web: this.webLogin() };
    }
    return this.done({ primary: this.normalize(raw) }, input);
  }

  /** 观察 web step：安装桥 + 读一次状态快照。 */
  observeStep(data, message) {
    return {
      kind: 'web',
      message,
      web: this.scriptWeb(login.observe(data.session), 'https://pan.baidu.com/'),
    };
  }

  commandStep(data, action, params, message) {
    return {
      kind: 'web',
      message,
      web: this.scriptWeb(`${login.bootstrap(data.session)}\n;${login.command(data.session, action, params)}`, 'https://pan.baidu.com/'),
    };
  }

  /** @param {string} script @param {string} url */
  scriptWeb(script, url) {
    return {
      url,
      allowedHosts: ['pan.baidu.com'],
      capture: 'script',
      script,
      scriptIntervalMs: 500,
      cookieDomains: ['https://pan.baidu.com'],
      userAgent: WEB_UA,
      desktopMode: true,
    };
  }

  /** 短信状态机（对应 baidu_login_panel 的 send / submit 交互）。 */
  async pollSms(input, data) {
    const result = String(input?.webResult?.value ?? '').trim();
    const state = login.decode(result);
    switch (data.stage) {
      case 'arming':
        if (!state.ready) return this.observeStep(data, '正在准备百度官方登录…');
        if (state.mode !== 'sms') {
          data.stage = 'mode-sms';
          return this.commandStep(data, 'mode', { mode: 'sms' }, '正在准备百度官方登录…');
        }
        data.stage = 'send-dispatch';
        return this.commandStep(data, 'send', { id: newId(), mobile: data.mobile, agreed: true }, '正在发送验证码，请在百度页面完成可能出现的安全验证');
      case 'mode-sms':
        requireThat(result === 'ready' || (state.ready && state.mode === 'sms'), NOT_READY);
        data.stage = 'arming';
        return this.observeStep(data, '正在准备百度官方登录…');
      case 'send-dispatch':
        requireThat(result === 'started', NOT_READY);
        data.stage = 'watching-send';
        return this.observeStep(data, '正在发送验证码，请在百度页面完成可能出现的安全验证');
      case 'watching-send': {
        if (state.phase === 'sent') {
          data.stage = 'awaiting-code';
          const mobile = data.mobile;
          return {
            kind: 'sms',
            mobile: `${mobile.slice(0, 3)}****${mobile.slice(7)}`,
            expiresAt: this.now() + SMS_TTL_MS,
          };
        }
        if (state.phase === 'verify') return this.observeStep(data, '请打开百度验证页面，按提示完成验证或查看原因');
        return this.observeStep(data, '正在发送验证码，请在百度页面完成可能出现的安全验证');
      }
      case 'awaiting-code': {
        const code = String(input?.code ?? '').trim();
        requireThat(login.validCode(code), '请输入6位短信验证码');
        data.stage = 'submit-dispatch';
        return this.commandStep(data, 'submit', { id: newId(), code }, '正在登录，出现安全验证时请在百度页面完成');
      }
      case 'submit-dispatch':
        requireThat(result === 'started', NOT_READY);
        data.stage = 'watching-submit';
        return this.observeStep(data, '正在完成登录，请按百度页面提示操作');
      case 'watching-submit':
        if (state.phase === 'verify') return this.observeStep(data, '请打开百度验证页面，按提示完成验证或查看原因');
        return this.observeStep(data, '正在完成登录，请按百度页面提示操作');
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  /** 扫码状态机：二维码展示在官方页内，桥只回传 qrState。 */
  async pollQr(input, data) {
    const result = String(input?.webResult?.value ?? '').trim();
    const state = login.decode(result);
    switch (data.stage) {
      case 'qr-watch':
        if (!state.ready) return this.observeStep(data, '正在准备百度官方登录…');
        if (state.mode !== 'qrcode') {
          data.stage = 'qr-mode';
          return this.commandStep(data, 'mode', { mode: 'qrcode' }, '正在获取登录二维码…');
        }
        if (state.qrState === 'expired') {
          data.stage = 'qr-refresh';
          return this.commandStep(data, 'refresh', {}, '二维码已失效或加载失败，请重新获取');
        }
        if (state.qrState === 'scanned') return this.observeStep(data, '已扫码，请在手机百度网盘中确认');
        return this.observeStep(data, '请使用百度网盘 App 扫码并确认登录');
      case 'qr-mode':
        requireThat(result === 'ready', NOT_READY);
        data.stage = 'qr-watch';
        return this.observeStep(data, '正在获取登录二维码…');
      case 'qr-refresh':
        requireThat(result === 'ready', NOT_READY);
        data.stage = 'qr-watch';
        return this.observeStep(data, '请使用百度网盘 App 扫码并确认登录');
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  /** 登录完成：绑定安装身份 + 注入壳设备环境后验证账号。 */
  async done(credentials, input = {}) {
    this.base.client.setDeviceEnvironment(input?.device);
    const fields = { ...credentials };
    if (!/^[A-Fa-f0-9]{32}\|0$/.test(String(fields.installationDevice ?? ''))) {
      fields.installationDevice = this.base.client.deviceId;
    }
    const result = await this.base.authenticate(fields);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 服务接口 ─────────

  /** 安装身份在首次生成后随 authPatch 持久化（wenxi 存 vault secret）。 */
  authPatch(auth) {
    const deviceId = this.base.deviceIdOf(auth);
    return auth?.installationDevice === deviceId ? {} : { installationDevice: deviceId };
  }

  async probe({ auth }) {
    const result = await this.base.authenticate(auth);
    return { ok: true, account: result.account, authPatch: this.authPatch(auth) };
  }

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget((p) => this.checkIn(p, item));
  }

  /**wenxi _baidu 探针（resource_link_probe.dart:344-390），匿名。 */
  async checkIn(http0, item) {
    const id = this.shareId(item.url);
    if (!id) return probe.STATE.UNSUPPORTED;
    const headers = { Referer: `${WEB}/s/1${id}` };
    if (item.password) {
      const response = await http0.request(query(`${WEB}/share/verify`, { surl: id }), {
        body: form({ pwd: item.password, vcode: '', vcode_str: '' }),
        headers,
        contentType: 'application/x-www-form-urlencoded; charset=utf-8',
      });
      const value = response.json;
      const error = probe.error(value, { field: 'errno', success: new Set(['0']), locked: new Set(['-9', '-12']) });
      if (error) return error;
      if (!response.successful) return probe.STATE.UNKNOWN;
      const key = jStr(value, 'randsk');
      if (!key || /[\x00-\x20\x7f;]/.test(key)) return probe.STATE.UNKNOWN;
      headers.Cookie = `BDCLND=${key}`;
    }
    const value = await http0.json(query(`${WEB}/share/list`, {
      web: 1,
      page: 1,
      num: 1,
      order: 'time',
      desc: 1,
      showempty: 0,
      shorturl: id,
      root: 1,
      clienttype: 0,
    }), { headers });
    const error = probe.error(value, { field: 'errno', success: new Set(['0']), locked: new Set(['-9', '-12']) });
    return error ?? probe.files(value.list, new Set(['fs_id']));
  }

  async shareResolve({ url, password = '', auth = null }) {
    const link = { url, shareId: this.shareId(url), passcode: password || passcodeFromUrl(url) || undefined };
    requireThat(link.shareId, '百度分享链接缺少短链接 ID');
    const share = await this.base.openShare(link, auth);
    const files = await this.base.list(share, share.rootId, auth);
    return { share, files, authPatch: this.authPatch(auth) };
  }

  async shareList({ share, parent = '', auth = null }) {
    const files = await this.base.list(share, parent || share.rootId, auth);
    return { files, authPatch: this.authPatch(auth) };
  }

  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    const spec = forPlayback
      ? await this.base.playback(share, file, auth)
      : await this.base.download(share, file, auth);
    return specOut(spec, this.authPatch(auth));
  }

  /** 个人盘列目录：根目录 '/'（服务层默认 parent '0' 视为根）。 */
  async personalList({ parent = '/', auth }) {
    const share = await this.base.openPersonal(auth);
    const parentId = !parent || parent === '0' ? '/' : parent;
    const files = await this.base.list(share, parentId, auth);
    return { files, authPatch: this.authPatch(auth) };
  }

  async personalFileUrl({ file, auth, forPlayback = true }) {
    const spec = forPlayback
      ? await this.base.playback(await this.base.openPersonal(auth), file, auth)
      : await this.base.download(await this.base.openPersonal(auth), file, auth);
    return specOut(spec, this.authPatch(auth));
  }

  /** 临时目录清理（契约 §六 B 形态）。 */
  async runCleanup(args) {
    await this.base.runCleanup(args);
  }
}

/** spec → 对外取链结果。 */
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

module.exports = { BaiduDriver };
