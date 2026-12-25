'use strict';
// 夸克网盘驱动。协议实现在 quark_uc.js（夸克/UC 共用基类），本文件只做
// 登录状态机与服务接口适配。登录流程移植自 wenxi lib/data/providers/quark_login.dart；
// 网页登录目标移植自 lib/domain/auth.dart 的 WebLoginTarget.targets[quark]。
//
// 登录 step 形态：
//   {kind:'web',    web:{…}}                      → 服务层转成 409 need_web，壳开 WebView 采集
//   {kind:'qrcode', content, expiresAt, pollMs}   → 壳渲染二维码并轮询
//   {kind:'sms',    mobile, expiresAt}            → 壳让用户输验证码后轮询
//   {kind:'done',   credentials, account}         → 完成，壳写回 Hive

const { AppError, requireThat } = require('../core/errors');
const { jStr, jInt, jObj } = require('../core/json');
const { passcodeFromUrl } = require('../core/links');
const probe = require('../core/probe');
const { QuarkUcDriver } = require('./quark_uc');
const login = require('./quark_login');

const DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) ';

class QuarkDriver {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.base = new QuarkUcDriver('quark', deps);
    this.now = deps.now ?? Date.now;
  }

  meta() {
    return {
      id: 'quark',
      label: '夸克网盘',
      version: '0.1.0',
      loginModes: ['web', 'qrcode', 'sms', 'cookie'],
      supportsShare: true,
      // 分享解析与检测游客可用；下载/播放必须登录
      shareRequiresAccount: false,
      downloadRequiresAccount: true,
      probeable: true,
      portedFrom: {
        repo: 'https://github.com/z7786/wenxi',
        commit: '97d6a05',
        files: [
          'lib/data/providers/quark_uc.dart',
          'lib/data/providers/cookie_cloud.dart',
          'lib/data/providers/quark.dart',
          'lib/data/providers/quark_playback.dart',
          'lib/data/providers/quark_login.dart',
          'lib/domain/quark_sms_verification.dart',
          'lib/data/resource_link_probe.dart',
        ],
      },
    };
  }

  /** 网页登录目标（WebLoginTarget.targets[quark]），壳据此开登录 WebView。 */
  webLogin() {
    return {
      url: 'https://pan.quark.cn/?fr=pc&platform=pc',
      allowedHosts: ['pan.quark.cn'],
      capture: 'cookie',
      cookieDomains: ['https://pan.quark.cn'],
      clearCookieDomains: [],
      userAgent: `${DESKTOP}Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.0.8.649`,
      desktopMode: true,
      // 壳轮询到这两个 Cookie 即可结束采集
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

  // ───────── 登录状态机 ─────────

  /** @param {{mode: string, input: any, data: Record<string, any>}} ctx */
  async loginStart({ mode, input = {}, data }) {
    data.mode = mode;
    switch (mode) {
      case 'web':
        return { kind: 'web', message: '请在网页中登录夸克网盘', web: this.webLogin() };
      case 'cookie':
        return this.done({ primary: this.normalize(input.raw ?? '') });
      case 'qrcode': {
        data.attempt = this.newAttempt();
        const requestedAt = this.now();
        const result = await data.attempt.qr('getTokenForQrcodeLogin');
        const token = jStr(jObj(jObj(result, 'data'), 'members'), 'token');
        requireThat(
          jInt(result, 'status') === 2000000 && login.validTicket(token),
          '夸克登录二维码获取失败，请重试或切换网页登录',
        );
        data.expiresAt = requestedAt + login.QR_LIFETIME_MS;
        data.token = token;
        return this.qrStep(data);
      }
      case 'sms': {
        const mobile = String(input.mobile ?? '').trim();
        requireThat(login.validMobile(mobile), '请输入正确的手机号');
        data.attempt = this.newAttempt();
        data.mobile = mobile;
        data.slider = false;
        return this.captchaStep(data, '请完成夸克安全验证');
      }
      default:
        throw new AppError(`夸克不支持该登录方式：${mode}`, { code: 'bad_mode' });
    }
  }

  /** @param {{input: any, data: Record<string, any>}} ctx */
  async loginPoll({ input = {}, data }) {
    switch (data.mode) {
      case 'web':
        return this.finishWeb(input);
      case 'qrcode':
        return this.pollQr(data);
      case 'sms':
        return this.pollSms(input, data);
      default:
        throw new AppError('登录方式无效，请重新开始', { code: 'bad_mode' });
    }
  }

  newAttempt() {
    return new login.QuarkLoginAttempt(this.now);
  }

  /** @param {Record<string, any>} data */
  qrStep(data) {
    const url = new URL('https://su.quark.cn/4_eMHBJ');
    const q = url.searchParams;
    q.set('token', data.token);
    q.set('client_id', login.CLIENT_ID);
    q.set('ssb', 'weblogin');
    q.set('uc_param_str', '');
    q.set('uc_biz_str', 'S:custom|OPT:SAREA@0|OPT:IMMERSIVE@1|OPT:BACK_BTN_STYLE@0');
    return { kind: 'qrcode', content: url.toString(), expiresAt: data.expiresAt, pollMs: 2000 };
  }

  /** @param {Record<string, any>} data */
  async pollQr(data) {
    if (this.now() >= data.expiresAt) {
      data.attempt.close();
      throw new AppError('二维码已过期，请重新获取', { code: 'qr_expired' });
    }
    const result = await data.attempt.qr('getServiceTicketByQrcodeToken', { token: data.token });
    const status = jInt(result, 'status');
    if (status === 50004002) {
      data.attempt.close();
      throw new AppError('二维码已过期，请重新获取', { code: 'qr_expired' });
    }
    if (status === 50004001) return { kind: 'qrcode', pending: true, expiresAt: data.expiresAt, pollMs: 2000 };
    const ticket = jStr(jObj(jObj(result, 'data'), 'members'), 'service_ticket');
    requireThat(status === 2000000 && login.validTicket(ticket), '夸克扫码确认失败，请重新获取二维码或切换网页登录');
    const credentials = await data.attempt.exchange(ticket, { plausible: (c) => this.plausible(c) });
    data.attempt.close();
    return this.done(credentials);
  }

  /**
   * @param {Record<string, any>} data
   * @param {string} message
   */
  captchaStep(data, message) {
    return {
      kind: 'web',
      message,
      web: {
        url: login.MOBILE_PAGE,
        allowedHosts: ['uop.quark.cn'],
        capture: 'script',
        // 官方页面自带验证码 SDK；脚本只收集验证凭证，发短信与提交仍在原生表单里
        script: login.captchaCaptureScript({ useSlider: data.slider }),
        scriptIntervalMs: 500,
        userAgent: login.WEB_UA,
      },
    };
  }

  /**
   * @param {any} input
   * @param {Record<string, any>} data
   */
  async pollSms(input, data) {
    if (data.awaiting === 'sms') {
      const code = String(input.code ?? '').trim();
      requireThat(this.now() < data.expiresAt, '短信验证码已过期，请重新获取');
      requireThat(login.validCode(code), '请输入4位短信验证码');
      const result = await data.attempt.form('commit', {
        ...data.proof.fields,
        client_id: login.CLIENT_ID,
        display: 'pc',
        transmission_mode: 'pm',
        login_name: data.mobile,
        sms_code: code,
      });
      requireThat(
        jInt(result, 'status') === 20000,
        '短信验证码错误、已过期或登录受限，请重新获取验证码或切换网页登录',
      );
      const ticket = jStr(result, 'data');
      requireThat(login.validTicket(ticket), '夸克未返回有效登录票据，请重新登录');
      const credentials = await data.attempt.exchange(ticket, {
        mobile: data.mobile,
        plausible: (c) => this.plausible(c),
      });
      data.attempt.close();
      return this.done(credentials);
    }
    // 壳回传：脚本采集到的字段（webResult.value，JSON 串）+ 验证页域下的 Cookie
    const wr = input?.webResult ?? {};
    let proof = null;
    if (typeof wr.value === 'string' && wr.value.trim()) {
      try {
        const fields = JSON.parse(wr.value);
        const cookies = splitCookieHeader(wr.cookies);
        if (fields && typeof fields === 'object') proof = { fields, cookies };
      } catch {
        proof = null;
      }
    }
    requireThat(proof != null, '已取消安全验证');
    requireThat(login.captchaProofValid(proof), '夸克安全验证未完成，请重试或切换网页登录');
    data.attempt.cookies.absorb(new URL(login.MOBILE_PAGE), { setCookies: () => proof.cookies });
    const f = proof.fields;
    const result = await data.attempt.form('sendSmsCode', {
      display: 'pc',
      client_id: login.CLIENT_ID,
      login_name: data.mobile,
      captcha_id: '',
      captcha_val: '',
      sig: f.sig ?? '',
      session_id: f.session_id ?? '',
      token: f.token ?? '',
      key: f.key ?? '',
      cwk_data: '',
      nvc_data: f.nvc_data ?? '',
      scene: f.nc_scene ?? 'nvc_login',
      captcha_data: f.captcha_data,
      scene_v2: f.scene_v2,
    });
    // 只有验证码被明确拒绝才回退滑块；网络错误绝不重放发短信
    if (jInt(result, 'status') === 20180001 && !data.slider) {
      data.slider = true;
      return this.captchaStep(data, '请完成夸克安全验证');
    }
    // 二次滑块仍被拒：按 wenxi quark_login.dart:154 归因为安全验证，而非发送失败
    requireThat(
      jInt(result, 'status') === 2000000,
      data.slider
        ? '夸克安全验证未通过，请重试或切换网页登录'
        : '夸克短信发送失败或请求过于频繁，请稍后重试或切换网页登录',
    );
    data.proof = proof;
    data.awaiting = 'sms';
    data.expiresAt = this.now() + 600000;
    const mobile = data.mobile;
    return {
      kind: 'sms',
      mobile: `${mobile.slice(0, 3)}****${mobile.slice(7)}`,
      expiresAt: data.expiresAt,
    };
  }

  /** @param {any} input */
  async finishWeb(input) {
    const raw = input?.webResult?.cookies ?? '';
    if (typeof raw !== 'string' || !raw.trim()) {
      return { kind: 'web', message: '请在网页中登录夸克网盘', web: this.webLogin() };
    }
    return this.done({ primary: this.normalize(raw) });
  }

  /** 用新凭据打一次账号接口，带回刷新后的 Cookie。 */
  async done(credentials) {
    const result = await this.base.authenticate(credentials);
    return { kind: 'done', credentials: result.credentials, account: result.account };
  }

  // ───────── 服务接口 ─────────

  async probe({ auth }) {
    const result = await this.base.authenticate(auth);
    return { ok: true, account: result.account, authPatch: changedKeys(auth, result.credentials) };
  }

  /** @param {{url: string, password?: string}} item */
  async check({ item }) {
    return probe.withBudget((p) => this.base.checkIn(p, item));
  }

  async shareResolve({ url, password = '', auth = null }) {
    const link = { url, shareId: this.shareId(url), passcode: password || passcodeFromUrl(url) || undefined };
    requireThat(link.shareId, '不是夸克网盘分享链接');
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
   * 在外层会话里执行取链（其内部 run 会复用同一会话），以便带回 authPatch。
   * forPlayback=true 走 wenxi 的 playback()：分享必须登录、转存后快传取址；
   * forPlayback=false 走 wenxi 的 download()：先试免转存分享直链（夸克游客 50MB 内可用），
   * 不可用再回退转存。
   */
  async shareFileUrl({ share, file, auth = null, forPlayback = true }) {
    return this.base.run(auth, share.metadata.cookie, async (session) => {
      const spec = forPlayback
        ? await this.base.prepare(share, file, auth, { forPlayback: true })
        : await this.base.download(share, file, auth);
      return specOut(spec, this.base.authPatch(session));
    });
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

/** 新旧凭据的差异（只回变化的键）。 */
function changedKeys(before, after) {
  const patch = {};
  for (const [k, v] of Object.entries(after ?? {})) {
    if (before?.[k] !== v) patch[k] = v;
  }
  return patch;
}

/** "a=1; b=2" → ['a=1; domain=uop.quark.cn', …]（验证页域下的 Cookie，供登录 cookie 罐吸收）。 */
function splitCookieHeader(text) {
  return String(text ?? '')
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part.includes('=') && !/^(path|domain|expires|max-age|samesite|secure|httponly)=/i.test(part))
    .map((part) => `${part}; domain=uop.quark.cn`);
}

/** DownloadSpec → 对外取链结果。 */
function specOut(spec, authPatch) {
  return {
    url: spec.url,
    headers: spec.headers,
    fileName: spec.fileName ?? null,
    expectedSize: spec.expectedSize ?? null,
    checksumType: spec.checksumType ?? null,
    checksumValue: spec.checksumValue ?? null,
    guestDownload: spec.guestDownload === true,
    // 夸克直链无显式有效期：取链即用，失败重取
    expiresAt: null,
    cleanupToken: spec.cleanup?.token ?? null,
    authPatch,
  };
}

module.exports = { QuarkDriver };
