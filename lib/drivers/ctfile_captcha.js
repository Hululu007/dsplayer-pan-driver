'use strict';
// 城通官方托管验证（登录 + 公开分享）。移植自 wenxi lib/domain/ctfile_captcha.dart：
// 一次验证属于一个 challenge，凭据由官方端点消费；图片验证码走 rest 端点，
// altcha / cap / turnstile 走 h5.ctfile.com 托管页（WebView 注入脚本采集结果消息）。

const { AppError, requireThat } = require('../core/errors');
const { form, newId } = require('../core/json');
const webTokens = require('../core/web_tokens');

const TYPES = ['image', 'altcha', 'cap', 'turnstile'];
const ORIGIN = 'https://h5.ctfile.com';
const REST_ORIGIN = 'https://rest.ctfile.com';

class CtfileCaptchaChallenge {
  /**
   * @param {string} type
   * @param {{message?: string, share?: boolean, imageHeaders?: Record<string, string>}} [options]
   */
  constructor(type, { message = '请完成城通安全验证', share = false, imageHeaders = {} } = {}) {
    requireThat(TYPES.includes(type), '城通验证方式已变化，请使用官网登录后的 Session Token');
    this.type = type;
    this.state = newId();
    this.message = message;
    this.share = share === true;
    this.imageHeaders = { ...imageHeaders };
  }

  static get origin() {
    return ORIGIN;
  }

  static get restOrigin() {
    return REST_ORIGIN;
  }

  get isImage() {
    return this.type === 'image';
  }

  get source() {
    return this.type === 'turnstile' ? 'ctfile-turnstile' : 'ctfile-captcha';
  }

  /** 托管验证页地址（altcha / cap / turnstile）。 */
  get url() {
    requireThat(!this.isImage, '请使用图片验证码');
    return `${ORIGIN}/captcha/${this.type}.html?${form({
      source: this.share ? 'urlweb' : 'p8',
      action: this.share ? 'share_passcode' : 'login',
      lang: 'zh-hans',
      theme: 'light',
      api: this.share ? 'https://urlapi.ctfile.com' : REST_ORIGIN,
    })}`;
  }

  /** 页面地址是否就是本 challenge 的托管页（ctfile_captcha.dart:42-57）。 */
  trustedPage(value) {
    if (this.isImage) return false;
    let uri = null;
    try {
      uri = new URL(String(value ?? ''));
    } catch {
      return false;
    }
    if (uri.protocol !== 'https:' || uri.hostname !== new URL(this.url).hostname || (!uri.port && Number(uri.port) !== 443)) {
      return uri !== null && uri.protocol === 'https:' && uri.hostname === new URL(this.url).hostname && uri.pathname === new URL(this.url).pathname;
    }
    const expected = new URL(this.url);
    return (
      uri.pathname === expected.pathname &&
      [...expected.searchParams.entries()].every(([key, value]) => uri.searchParams.getAll(key).length === 1 && uri.searchParams.get(key) === value)
    );
  }

  /** @param {string} id */
  imageUrl(id) {
    requireThat(this.isImage && /^[a-f0-9]{32}$/.test(String(id ?? '')), '城通验证码标识无效');
    return `${REST_ORIGIN}/p8/public/captcha/get?${form({ act: 'login', id, lang: 'zh-hans' })}`;
  }

  /** @returns {CtfileCaptchaProof} */
  imageProof(id, answer) {
    this.imageUrl(id);
    const value = String(answer ?? '').trim();
    requireThat(/^[A-Za-z0-9]{5}$/.test(value), '请输入图片中的五位验证码');
    return new CtfileCaptchaProof(this.state, this.type, value, id);
  }

  /** 托管页采集到的结果消息 → proof（成功事件之外一律不收）。 */
  proofFromMessage(value) {
    const data = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    if (
      this.isImage ||
      data.source !== this.source ||
      data.type !== this.type ||
      data.event !== 'success' ||
      typeof data.token !== 'string' ||
      !webTokens.validToken(data.token)
    ) {
      return null;
    }
    return new CtfileCaptchaProof(this.state, this.type, data.token);
  }

  get pageGuard() {
    return `window === window.top && location.origin === '${ORIGIN}' && location.pathname === ${JSON.stringify(new URL(this.url).pathname)}`;
  }

  /** 页面加载时注入一次：桥接结果消息（altcha 另挂 verified 事件）。 */
  get installScript() {
    return `(() => {
    if (!(${this.pageGuard}) || window.__asterCtfileCaptureInstalled) return;
    window.__asterCtfileCaptureInstalled = true;
    const receive = raw => {
      let message;
      try { message = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (_) { return; }
      if (!message || message.source !== ${JSON.stringify(this.source)} ||
          message.type !== ${JSON.stringify(this.type)} ||
          !['ready','verifying','interactive','success','expired','error'].includes(message.event)) return;
      window.__asterCtfileCaptcha = {
        source: message.source, type: message.type, event: message.event,
        token: typeof message.token === 'string' ? message.token : '',
        error: typeof message.error === 'string' ? message.error : ''
      };
    };
    window.ReactNativeWebView = {postMessage: receive};
    if (${JSON.stringify(this.type)} === 'altcha') {
      const attach = () => {
        const widget = document.querySelector('altcha-widget');
        if (!widget) return;
        const success = token => receive({source: 'ctfile-captcha', type: 'altcha', event: 'success', token});
        widget.addEventListener('verified', event => success(event.detail?.payload || ''));
        if (widget.querySelector('.altcha')?.getAttribute('data-state') === 'verified') {
          success(widget.querySelector('input[type="hidden"]')?.value || '');
        }
      };
      if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', attach, {once:true});
      else attach();
    }
  })();`;
  }

  /** 周期采集：读到结果即返回 JSON 串（壳以非空字符串判定采集完成）。 */
  get captureScript() {
    return `(() => {
    if (!(${this.pageGuard})) return '';
    const message = window.__asterCtfileCaptcha;
    window.__asterCtfileCaptcha = null;
    return message ? JSON.stringify(message) : '';
  })();`;
  }

  /** 契约 web 描述用的单脚本：首次执行装桥，之后每轮采集结果。 */
  get pollScript() {
    return `(() => {
  ${this.installScript}
  ${this.captureScript}
})();`;
  }
}

class CtfileCaptchaProof {
  /** @param {string} state @param {string} type @param {string} value @param {string} [id] */
  constructor(state, type, value, id = '') {
    this.state = state;
    this.type = type;
    this.value = value;
    this.id = id;
  }

  /** @param {CtfileCaptchaChallenge} challenge */
  belongsTo(challenge) {
    return this.state === challenge.state && this.type === challenge.type;
  }

  get fields() {
    return this.type === 'image' ? { captcha_id: this.id, captcha: this.value } : { [`${this.type}_token`]: this.value };
  }
}

module.exports = { CtfileCaptchaChallenge, CtfileCaptchaProof, AppError };
