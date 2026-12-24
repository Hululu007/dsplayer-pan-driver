'use strict';
// 百度官方登录 SDK 的页面桥（对应 wenxi lib/domain/baidu_web_login.dart 的 BaiduWebLogin）。
// 设备签名、验证码、短信下发、扫码轮询与凭据交换全部留在官方页面内完成；桥只回传
// 结果码与状态快照（绝不回传 SDK 响应 / 登录票据 / 手机号 / 验证码）。
// 服务化差异：wenxi 由壳在 WebView 内直接 evaluateJavascript 执行命令；这里把
// bootstrap / command / read 拼成壳周期执行的 script 字符串，经 webResult.value 回收结果。

const ORIGIN = 'https://pan.baidu.com';

const validMobile = (value) => /^1[3-9]\d{9}$/.test(String(value).trim());
const validCode = (value) => /^\d{6}$/.test(String(value).trim());

/**wenxi qrImage：只接受官方 passport 二维码图片地址。 */
function qrImage(value) {
  if (typeof value !== 'string' || !value || value.length > 4096) return '';
  let uri = null;
  try {
    uri = new URL(value);
  } catch {
    return '';
  }
  return uri.protocol === 'https:' && uri.hostname === 'passport.baidu.com' && (!uri.port || uri.port === '443') && !uri.username && !uri.password && uri.pathname === '/v2/api/qrcode' ? value : '';
}

/**wenxi trusted：只在官方首页根路径上驱动桥。 */
function trusted(value) {
  let uri = null;
  try {
    uri = new URL(String(value ?? ''));
  } catch {
    return false;
  }
  return uri.protocol === 'https:' && uri.hostname === 'pan.baidu.com' && (!uri.port || uri.port === '443') && !uri.username && !uri.password && (uri.pathname === '/' || uri.pathname === '');
}

/**wenxi decode。 */
function decode(value) {
  try {
    if (typeof value === 'string') value = JSON.parse(value);
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}

const GUARD =
  "window.top === window && location.protocol === 'https:' &&\n" +
  "    location.hostname === 'pan.baidu.com' && (!location.port || location.port === '443') &&\n" +
  "    !new URL(location.href).username && !new URL(location.href).password && (location.pathname === '/' || location.pathname === '')";

/** 可视区宽度与弹窗缩放比：[view, scale]（页面内执行体，fitPopupSrc 拼接用）。 */
function fitViewSrc() {
  return "(window.visualViewport?.width || document.documentElement.clientWidth)";
}

/** 把官方登录弹窗压回可视区（页面内执行的 IIFE 源码）。
 *  手机 WebView 上百度登录弹窗会被排到可视区外 / 比屏幕宽；百度登录 SDK 后加载的
 *  外站样式表带 !important 的居中规则会盖掉注入样式（文档序靠后者胜），所以
 *  双 id 选择器 + 每次调用都把样式挪到 head 末尾。桥的 layout() 每次快照调一次，
 *  无桥的网页登录由壳采集页周期执行（web.pageScript）。 */
function fitPopupSrc() {
  return `(() => {
        if (!document.head || location.hostname !== 'pan.baidu.com') return '';
        const view = Math.max(280, Math.round(${fitViewSrc()}));
        const scale = Math.min(1, (view - 16) / 400);
        let style = document.getElementById('aster-baidu-login-layout');
        if (!style) {
          style = document.createElement('style'); style.id = 'aster-baidu-login-layout';
          style.textContent = '#passport-login-pop#passport-login-pop{position:fixed!important;left:' + (view / 2) + 'px!important;top:24px!important;transform:translateX(-50%) scale(' + scale + ')!important;transform-origin:top center!important;width:400px!important}' +
            '#passport-login-pop#passport-login-pop>.tang-foreground{width:400px!important}' +
            '#passport-login-pop#passport-login-pop .pass-login-pop-content{padding-left:0!important;background:none!important}';
        }
        document.head.appendChild(style);
        return 'ok';
      })()`;
}

/**wenxi bootstrap：安装页面桥（幂等，session 不一致时返回 blocked）。 */
function bootstrap(session) {
  return BOOTSTRAP_SRC.replace('__SESSION__', JSON.stringify(session))
    .replace('__FIT_VIEW__', fitViewSrc()).replace('__FIT_POPUP__', fitPopupSrc());
}

/**wenxi command：向桥下发一次命令并回收结果字符串。 */
function command(session, action, data = {}) {
  return `(() => {
        if (!(${GUARD})) return 'blocked';
        const bridge = window.__asterlinkBaiduLogin;
        if (!bridge || bridge.session !== ${JSON.stringify(session)}) return 'waiting';
        return bridge.command(${JSON.stringify(action)}, ${JSON.stringify(data)});
      })();`;
}

const read = (session) => command(session, 'read');

/** 观察：安装桥后立刻读一次状态快照（一次脚本执行完成「安装 + 读」）。 */
function observe(session) {
  return `${bootstrap(session)}\n;${read(session)}`;
}

const BOOTSTRAP_SRC = String.raw`(() => {
    if (!(window.top === window && location.protocol === 'https:' &&
        location.hostname === 'pan.baidu.com' && (!location.port || location.port === '443') &&
        !new URL(location.href).username && !new URL(location.href).password && (location.pathname === '/' || location.pathname === ''))) return 'blocked';
    const session = __SESSION__;
    if (window.__asterlinkBaiduLogin) {
      return window.__asterlinkBaiduLogin.session === session ? 'ready' : 'blocked';
    }
    let instance, mode = 'sms', phase = '', sentAt = 0, startedAt = 0;
    let generation = 0, smsGeneration = 0, paused = false, closed = false, opened = false, channelPending = false;
    let deferredQr = null;
    const used = new Set();
    const element = name => instance?.getElement(name);
    const shown = node => !!node && node.getClientRects().length > 0 &&
      getComputedStyle(node).visibility !== 'hidden';
    const stop = () => { generation++; channelPending = false; deferredQr = null; instance?._stopChannel?.(); };
    const clear = () => {
      for (const name of ['smsPhone', 'smsVerifyCode']) {
        const input = element(name);
        if (input) input.value = '';
      }
    };
    const fill = (input, value) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (setter) setter.call(input, value); else input.value = value;
      input.dispatchEvent(new Event('input', {bubbles:true}));
      input.dispatchEvent(new Event('change', {bubbles:true}));
    };
    const layout = () => {
      if (!document.head) return;
      // 手机（窄可视区）保留页面自带的 width=device-width：强改视口会让布局视口
      // 远大于可视区（百度首页按桌面宽度排版，屏幕只露左上角）；宽窗口沿用
      // wenxi 的 520 视口，登录弹窗定位同原样
      if (__FIT_VIEW__ > 560) {
        let viewport = document.querySelector('meta[name="viewport"]');
        if (!viewport) {
          viewport = document.createElement('meta'); viewport.name = 'viewport';
          document.head.appendChild(viewport);
        }
        viewport.content = 'width=520,minimum-scale=0.3,maximum-scale=8,user-scalable=yes';
      }
      __FIT_POPUP__;
    };
    const attach = () => {
      if (closed || paused) return false;
      layout();
      if (instance) return true;
      const phone = document.querySelector('[id$="__smsPhone"]');
      const sdk = window.passport;
      if (!phone || !sdk?.tangramInst?.lang?.instance) {
        if (!opened) {
          const button = [...document.querySelectorAll('button,a')].find(e => e.textContent.trim() === '去登录');
          if (button) { opened = true; button.click(); }
        }
        return false;
      }
      instance = sdk.tangramInst.lang.instance(phone.id.replace(/__smsPhone$/, ''));
      if (!instance || typeof instance._changeLoginType !== 'function') { instance = null; return false; }
      const jsonp = sdk.data.jsonp;
      sdk.data.jsonp = function(url, ...args) {
        const path = new URL(url, 'https://passport.baidu.com').pathname;
        const qr = path === '/v2/api/getqrcode' || path === '/v3/login/main/qrbdusslogin';
        const epoch = generation, smsEpoch = smsGeneration;
        if (path === '/v3/login/main/qrbdusslogin' && !closed) phase = 'completing';
        const request = jsonp.call(this, url, ...args);
        if (qr && request && typeof request.success === 'function') {
          const success = request.success;
          request.success = function(callback) {
            return success.call(this, function(...values) {
              if (!closed && (!paused || path === '/v3/login/main/qrbdusslogin') && epoch === generation && mode === 'qrcode') return callback.apply(this, values);
            });
          };
        }
        if (path === '/v2/api/senddpass' && request && typeof request.success === 'function') {
          request.success(result => {
            if (closed || smsEpoch !== smsGeneration || mode !== 'sms') return;
            if (Number(result?.data?.errno) === 0) { sentAt = Date.now(); phase = 'sent'; }
            else phase = 'verify';
          });
        }
        return request;
      };
      Object.assign(sdk.data.jsonp, jsonp);
      const ajax = sdk.tangramInst.ajax;
      sdk.tangramInst.ajax = function(options, ...args) {
        const path = typeof options?.url === 'string' ? new URL(options.url, 'https://passport.baidu.com').pathname : '';
        if (path === '/v2/api/getqrcode' || (path === '/channel/unicast' && instance.config.channelType === 'qrcode')) {
          if (closed || paused || mode !== 'qrcode') return;
          const epoch = generation, success = options.success, error = options.error;
          const channel = path === '/channel/unicast';
          if (channel) channelPending = true;
          options = {...options, success: function(...values) {
            if (channel && epoch === generation) channelPending = false;
            if (channel && paused && !closed && epoch === generation && mode === 'qrcode') {
              deferredQr = () => {
                if (!closed && !paused && epoch === generation && mode === 'qrcode') return success?.apply(this, values);
              };
              return;
            }
            if (!closed && !paused && epoch === generation && mode === 'qrcode') return success?.apply(this, values);
          }, error: function(...values) {
            if (channel && epoch === generation) channelPending = false;
            if (!closed && !paused && epoch === generation && mode === 'qrcode') return error?.apply(this, values);
          }};
        }
        return ajax.call(this, options, ...args);
      };
      Object.assign(sdk.tangramInst.ajax, ajax);
      instance.on('loginError', () => { if (!closed) phase = 'verify'; });
      instance.on('loginSuccess', () => { if (!closed) phase = 'completing'; });
      instance.on('loginQrcodeCancel', () => { if (!closed) phase = 'cancelled'; });
      instance.on('changeLoginType', event => {
        if (closed || !['sms', 'qrcode', 'normal'].includes(event.loginType) || event.loginType === mode) return;
        stop(); smsGeneration++; phase = ''; mode = event.loginType;
        if (mode === 'qrcode') {
          const spare = sdk[instance.$getId('spareWData')];
          if (spare) spare.channelimg = '';
        }
      });
      stop();
      instance._changeLoginType('sms');
      return true;
    };
    const snapshot = () => {
      const ready = attach() && !!instance.bdPsWtoken;
      if ((phase === 'sending' || phase === 'submitting') && Date.now() - startedAt > 60000) phase = 'verify';
      let qrState = 'loading', qrUrl = '';
      if (mode === 'qrcode' && instance) {
        const img = element('qrcodeContent')?.querySelector('.tang-pass-qrcode-img');
        try {
          const url = new URL(img?.src || '');
          if (url.protocol === 'https:' && url.hostname === 'passport.baidu.com' &&
              (!url.port || url.port === '443') && !url.username && !url.password && url.pathname === '/v2/api/qrcode') qrUrl = url.href;
        } catch (_) {}
        if (shown(element('QrcodeSuccess'))) qrState = 'scanned';
        else if (shown(element('QrcodeRefresh')) || shown(element('QrcodeError')) || shown(element('QrcodeRisk')) || phase === 'cancelled') qrState = 'expired';
        else if (qrUrl) qrState = 'waiting';
      }
      return JSON.stringify({ready, mode, phase, sentAt, qrState, qrUrl});
    };
    window.__asterlinkBaiduLogin = {session, command(action, data = {}) {
      if (action === 'close') { closed = true; smsGeneration++; stop(); clear(); return 'closed'; }
      if (closed) return 'closed';
      if (action === 'pause') { paused = true; return 'paused'; }
      if (action === 'resume') {
        paused = false;
        if (deferredQr) {
          const callback = deferredQr; deferredQr = null; callback();
          return 'ready';
        }
        if (attach() && mode === 'qrcode' && phase !== 'completing' && !channelPending) {
          const spare = window.passport[instance.$getId('spareWData')];
          if (spare?.sign && phase !== 'cancelled') instance._createChannel(spare.sign);
          else { stop(); phase = ''; instance.refreshQrcode(); }
        }
        return 'ready';
      }
      if (action === 'read') return snapshot();
      if (paused || !attach() || !instance.bdPsWtoken) return 'waiting';
      if (phase === 'completing' || phase === 'sending' || phase === 'submitting') return 'busy';
      if (action === 'mode') {
        if (!['sms', 'qrcode'].includes(data.mode)) return 'invalid';
        stop(); smsGeneration++; clear(); phase = ''; mode = data.mode;
        if (mode === 'qrcode') {
          const spare = window.passport[instance.$getId('spareWData')];
          if (spare) spare.channelimg = '';
        }
        instance._changeLoginType(mode);
        return 'ready';
      }
      if (action === 'refresh') {
        if (mode !== 'qrcode') return 'invalid';
        stop(); phase = ''; instance.refreshQrcode(); return 'ready';
      }
      if (action !== 'send' && action !== 'submit') return 'invalid';
      if (typeof data.id !== 'string' || !data.id || used.has(data.id)) return 'used';
      used.add(data.id);
      if (used.size > 64) return 'used';
      if (mode !== 'sms' || !/^1[3-9]\d{9}$/.test(data.mobile || '') || data.agreed !== true) return 'invalid';
      if (action === 'send' && Date.now() - sentAt < 60000) return 'cooldown';
      if (action === 'submit' && !/^\d{6}$/.test(data.code || '')) return 'invalid';
      const phone = element('smsPhone'), code = element('smsVerifyCode');
      const agree = element('smsIsAgree');
      const country = element('smsPhoneCountryLabel')?.getAttribute('data-countrycode') || '';
      const button = element(action === 'send' ? 'smsTimer' : 'smsSubmit');
      if (!phone || !code || !agree || !button || button.disabled || !shown(button)) return 'waiting';
      if (!['', '86', '+86', '0086'].includes(country)) return 'waiting';
      fill(phone, data.mobile);
      fill(code, action === 'submit' ? data.code : '');
      if (!agree.checked) agree.click();
      if (!agree.checked) return 'invalid';
      startedAt = Date.now(); phase = action === 'send' ? 'sending' : 'submitting';
      button.click();
      return 'started';
    }};
    attach();
    return 'ready';
  })();`;

module.exports = { ORIGIN, validMobile, validCode, qrImage, trusted, decode, bootstrap, command, read, observe, fitPopupSrc };
