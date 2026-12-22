'use strict';
// 夸克登录（对应 wenxi lib/data/providers/quark_login.dart 的 QuarkLoginService /
// _QuarkLoginAttempt，与 lib/domain/quark_sms_verification.dart 的验证码采集脚本）。
// 三种方式与 pan.quark.cn 网页一致：扫码、短信（先过阿里验证）、网页登录后直填 Cookie。
// 每次登录一个独立 cookie 罐，与已保存账号隔离；票据换 Cookie 走 account/info + config。

const { AppError, NeedWeb, requireThat } = require('../core/errors');
const { jStr, jInt, jBool, jObj, newId, sleep } = require('../core/json');
const http = require('../core/http');
const { LoginCookieJar } = require('../core/cookie_jar');
const { mergeCookies } = require('../core/credentials');

const CLIENT_ID = '532';
const QR_LIFETIME_MS = 3 * 60 * 1000;
const ACCOUNT_ORIGIN = 'https://uop.quark.cn';
const MOBILE_PAGE = `${ACCOUNT_ORIGIN}/cas/custom/login?custom_login_type=mobile&client_id=${CLIENT_ID}&display=pc`;

const WEB_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 QuarkPC/6.0.8.649';
const CLOUD_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.12-a038f7b798 Safari/537.36 Channel/pckk_other_ch';

/** 验证页上要收集的字段名（对应 QuarkCaptchaProof.fieldNames）。 */
const CAPTCHA_FIELDS = [
  'redirect_uri',
  'change_uid',
  'transmission_mode',
  'nc_scene',
  'nc_appkey',
  'nvc_appkey',
  'nvc_data',
  'captcha_data',
  'scene_v2',
  'sig',
  'session_id',
  'token',
  'key',
  'origin',
];

const validMobile = (value) => /^1[0-9]{10}$/.test(String(value).trim());
const validCode = (value) => /^[0-9]{4}$/.test(String(value).trim());
const validTicket = (value) =>
  typeof value === 'string' &&
  value.length > 0 &&
  value.length <= 8192 &&
  !/[\s\x00-\x1f\x7f]/.test(value);

/** 校验壳回传的验证码凭证（对应 QuarkCaptchaProof.valid）。 */
function captchaProofValid(proof) {
  if (!proof || typeof proof !== 'object') return false;
  const fields = proof.fields ?? {};
  if (!fields.captcha_data || !fields.scene_v2) return false;
  return Object.entries(fields).every(
    ([k, v]) => CAPTCHA_FIELDS.includes(k) && String(v).length <= 32768 && !/[\x00-\x1f\x7f]/.test(String(v)),
  );
}

/** 短信登录前在官方验证页里收集验证凭证的注入脚本（原样移植 captureScript）。 */
function captchaCaptureScript({ useSlider }) {
  return `(() => {
    if (window !== window.top || location.origin !== '${ACCOUNT_ORIGIN}' ||
        location.pathname !== '/cas/custom/login') return '';
    const query = new URLSearchParams(location.search);
    if (query.getAll('client_id').length !== 1 || query.getAll('custom_login_type').length !== 1 ||
        query.get('client_id') !== '${CLIENT_ID}' || query.get('custom_login_type') !== 'mobile') return '';
    if (!document.body) return '';
    if (!window.__dsPanQuarkCaptcha) {
      window.__dsPanQuarkCaptcha = {instance: null, slider: false};
      const style = document.createElement('style');
      style.textContent = 'html,body{min-width:0!important;background:transparent!important}' +
        '.u_form{width:100%!important;max-width:480px!important;margin:24px auto!important;padding:16px!important;box-sizing:border-box}' +
        '.input-container>.line,#button,.u_other,#embedCont{display:none!important}' +
        '#nocaptcha{width:100%!important;min-height:48px}';
      document.head.appendChild(style);
      window.sendSmsCode = function() {};
      window.submitForm = function() {};
    }
    const sdk = window.AliyunCaptchaV2;
    const state = window.__dsPanQuarkCaptcha;
    if (!sdk) return '';
    if (${useSlider ? 'true' : 'false'} && sdk.captchaInstance && !state.slider) {
      state.slider = true;
      sdk.triggerFail({code: 'SERVER_VERIFY_FAILED'});
      return '';
    }
    if (sdk.captchaVerifyParam) {
      const fields = {};
      for (const name of ${JSON.stringify(CAPTCHA_FIELDS)}) {
        const input = document.querySelector('input[name="' + name + '"]');
        if (input) fields[name] = input.value;
      }
      fields.captcha_data = sdk.captchaVerifyParam;
      return JSON.stringify(fields);
    }
    if (!state.slider && sdk.captchaInstance && state.instance !== sdk.captchaInstance) {
      state.instance = sdk.captchaInstance;
      if (typeof sdk.captchaInstance.startTracelessVerification === 'function') {
        sdk.captchaInstance.startTracelessVerification();
      }
    }
    return '';
  })();`;
}

class QuarkLoginAttempt {
  constructor(now = Date.now) {
    this.now = now;
    this.cookies = new LoginCookieJar(['quark.cn', 'uop.quark.cn', 'pan.quark.cn', 'drive-pc.quark.cn'], () =>
      new Date(now()),
    );
    this.closed = false;
  }

  close() {
    this.closed = true;
    this.cookies.clear();
  }

  /** @param {URL} uri @param {Record<string, string>|null} form */
  async request(uri, form = null) {
    requireThat(!this.closed, '登录已取消，请重新登录');
    const isUopForm = uri.hostname === 'uop.quark.cn' && form !== null;
    const response = await http.request(form === null ? 'GET' : 'POST', uri.toString(), {
      body: form === null ? undefined : new URLSearchParams(form).toString(),
      contentType: form === null ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
      headers: {
        'User-Agent': uri.hostname === 'drive-pc.quark.cn' ? CLOUD_UA : WEB_UA,
        Origin: isUopForm ? ACCOUNT_ORIGIN : 'https://pan.quark.cn',
        Referer: isUopForm ? MOBILE_PAGE : 'https://pan.quark.cn/',
        Accept: 'application/json, text/plain, */*',
        ...(uri.hostname === 'uop.quark.cn' && uri.pathname.startsWith('/cas/ajax/')
          ? { 'Cache-Control': 'no-cache, no-store', Pragma: 'no-cache' }
          : {}),
        ...(this.cookies.header(uri) ? { Cookie: this.cookies.header(uri) } : {}),
      },
      followRedirects: false,
    });
    requireThat(!this.closed, '登录已取消，请重新登录');
    requireThat(response.status !== 429, '夸克登录请求过于频繁，请稍后重试');
    requireThat(response.successful, '夸克登录服务暂时不可用，请重试或切换网页登录');
    this.cookies.absorb(uri, response);
    return response;
  }

  async form(action, fields) {
    const uri = new URL(`${ACCOUNT_ORIGIN}/cas/custom/login/${action}?custom_login_type=mobile`);
    return (await this.request(uri, fields)).json;
  }

  async qr(action, extra = {}) {
    const uri = new URL(`${ACCOUNT_ORIGIN}/cas/ajax/${action}`);
    const q = uri.searchParams;
    for (const [k, v] of Object.entries({ client_id: CLIENT_ID, v: '1.2', request_id: newId(), ...extra })) {
      q.set(k, String(v));
    }
    return (await this.request(uri)).json;
  }

  /** 票据换网盘 Cookie：合并 pan.quark.cn 与 drive-pc.quark.cn 两域。 */
  async exchange(ticket, { mobile = null, plausible } = {}) {
    const info = (await this.request(new URL(`https://pan.quark.cn/account/info?st=${encodeURIComponent(ticket)}`))).json;
    requireThat(jBool(info, 'success'), '夸克登录票据已失效，请重新登录');
    const configUri = new URL('https://drive-pc.quark.cn/1/clouddrive/config?pr=ucpro&fr=pc');
    const config = (await this.request(configUri)).json;
    requireThat(jInt(config, 'status') === 200 && jInt(config, 'code') === 0, '夸克网盘登录状态获取失败，请重新登录');
    const cookie = mergeCookies([this.cookies.header(new URL('https://pan.quark.cn/')), this.cookies.header(configUri)]);
    requireThat(plausible ? plausible(cookie) : true, '夸克未返回完整网盘登录信息，请重试或切换网页登录');
    const user = jObj(info, 'data');
    const credentials = {
      primary: cookie,
      authType: mobile === null ? 'qrCookie' : 'smsCookie',
      ...(jStr(user, 'uid') ? { userId: jStr(user, 'uid') } : {}),
      ...(jStr(user, 'nickname') ? { nickname: jStr(user, 'nickname') } : {}),
      quarkSessionRefreshedAt: String(this.now()),
    };
    if (mobile !== null) credentials.username = mobile;
    return credentials;
  }
}

module.exports = {
  CLIENT_ID,
  QR_LIFETIME_MS,
  ACCOUNT_ORIGIN,
  MOBILE_PAGE,
  CAPTCHA_FIELDS,
  validMobile,
  validCode,
  validTicket,
  captchaProofValid,
  captchaCaptureScript,
  QuarkLoginAttempt,
  AppError,
  NeedWeb,
};
