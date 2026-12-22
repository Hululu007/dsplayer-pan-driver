'use strict';
// 天翼滑块 / 点选验证码。逐段移植自 wenxi lib/data/providers/tianyi_captcha.dart
// 的 TianyiCaptchaClient：get.do 取图 → 用户手势（points/rates/毫秒）→ check.do 校验。
// 纯算法在服务里完成：AES-CBC(key=IV) 打包（pb 大写 hex）+ RSA 包 key（cp）+ JSONP 剥壳。
// 手势轨迹由壳的验证页采集（web step capture=script）：本文件提供验证页 HTML 的构建器。

const { AppError, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, asJson, query } = require('../core/json');
const { aesCbc, rsaEncrypt, random } = require('../core/crypto');

// 天翼验证码专用 RSA 公钥（tianyi_captcha.dart:59-60）
const CAPTCHA_PUBLIC_KEY =
  'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDky91Sokyr2UI/K87VMiZp/Pmiggg4fFKgclUZoPCoO+FvdeU/wSvv59Z6fEZi4Uvtzzv5UqCMfFRykokoiGSq8B3X1kr24RbtsWif/+pxfRDCA8tXw3V2DIZ/a03tg8BBgQLpdWuwTmM1448WFIs5O9pyFgjKDFoo5cWvs88HBQIDAQAB';

const CALLBACK = 'asterlinkCaptcha';
const WIDTH = 310;

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
const id = (length) =>
  Array.from(random(length), (b) => ALPHABET[b % ALPHABET.length]).join('');

/**
 * 打包请求参数（_pack）：AES-CBC(json, key, IV=key) 大写 hex + RSA(base64(key))。
 * @param {Record<string, any>} data @param {string} appId @returns {{packed: Record<string, string>, key: Buffer}}
 */
function pack(data, appId) {
  const key = Buffer.from(id(16), 'utf8');
  const encrypted = aesCbc(true, Buffer.from(JSON.stringify(data), 'utf8'), key, key);
  return {
    packed: {
      pb: encrypted.toString('hex').toUpperCase(),
      cp: rsaEncrypt(CAPTCHA_PUBLIC_KEY, key.toString('base64')),
      appId,
      version: '1.0.1',
      reqId: id(32),
    },
    key,
  };
}

/** JSONP 剥壳 + 成功判据（_response）。 @param {import('../core/http').HttpResult} response */
function unwrap(response) {
  requireThat(response.successful && Buffer.byteLength(response.body) <= 2 * 1024 * 1024, '天翼验证码加载失败，请刷新重试');
  let text = response.body.trim();
  if (text.startsWith(`${CALLBACK}(`)) {
    if (text.endsWith(';')) text = text.slice(0, -1).trimRight();
    requireThat(text.endsWith(')'), '天翼验证码响应格式错误');
    text = text.slice(CALLBACK.length + 1, -1);
  }
  let result;
  try {
    result = asJson(JSON.parse(text));
  } catch {
    throw new AppError('天翼验证码响应格式错误');
  }
  requireThat(
    jStr(result, 'result') === '0',
    jStr(result, 'result') === '50009' ? '验证码尝试次数过多，请稍后再登录' : '天翼验证码未通过，请刷新后重新验证',
  );
  return result;
}

/** @param {string} value */
function imageBytes(value) {
  requireThat(String(value).length <= 900000, '天翼验证码图片过大，请刷新');
  const match = /^data:image\/(?:png|jpg|jpeg|webp);base64,([A-Za-z0-9+/=\r\n]+)$/.exec(String(value));
  requireThat(match != null, '天翼验证码图片格式已变化，请稍后重试');
  let bytes;
  try {
    bytes = Buffer.from(match[1].replace(/\s/g, ''), 'base64');
  } catch {
    throw new AppError('天翼验证码图片损坏，请刷新');
  }
  requireThat(bytes.length > 0 && bytes.length <= 650000, '天翼验证码图片无效');
  return bytes;
}

/**
 * 验证码客户端（绑定一次登录会话）。packFn 与 wenxi 构造器注入 LoginRsa/clock 同源，供测试替换。
 * @param {{request: (uri: string) => Promise<import('../core/http').HttpResult>, referer: string,
 *          appId: string, now?: () => number, packFn?: typeof pack}} options
 */
class TianyiCaptchaClient {
  constructor({ request, referer, appId, now, packFn }) {
    this.request = request;
    this.referer = referer;
    this.appId = appId;
    this.now = now ?? Date.now;
    this.packFn = packFn ?? pack;
    this.finger = random(4).readUInt32LE(0) & 0x7fffffff;
    this.current = null;
    this.created = 0;
  }

  /** 取验证码图（load）。 */
  async load() {
    const { packed } = this.packFn(
      {
        appId: this.appId,
        captchaType: 1,
        referer: this.referer,
        time: this.now(),
        finger: this.finger,
        width: '310',
      },
      this.appId,
    );
    const data = jObj(unwrap(await this.request(query('https://open.e.189.cn/gw/captcha/get.do', { ...packed, callback: CALLBACK }))), 'data');
    const type = jInt(data, 'captchaType');
    requireThat(type === 1 || type === 2, '天翼返回了暂不支持的验证方式');
    requireThat(jStr(data, 'token').length > 0 && jStr(data, 'token').length <= 8192, '天翼验证码缺少验证标识，请刷新');
    const instruction =
      type === 2
        ? jStr(data, 'front')
            .replace(/[\[\]"']/g, '')
            .split(',')
            .filter((s) => s.length)
            .join('、')
        : '向右拖动滑块，完成拼图';
    requireThat(instruction.length <= 120, '天翼验证码提示无效，请刷新');
    this.created = this.now();
    this.current = {
      type,
      token: jStr(data, 'token'),
      background: imageBytes(jStr(data, 'bg')).toString('base64'),
      piece: type === 1 ? imageBytes(jStr(data, 'front')).toString('base64') : null,
      instruction,
    };
    return this.current;
  }

  /**
   * 校验手势（verify）：挑战一次性，失败也要作废。
   * @param {{type: number, token: string}} image
   * @param {{points: {x: number, y: number}[], rates: {pointDiff: number, timeDiff: number}[], milliseconds: number}} gesture
   */
  async verify(image, gesture) {
    requireThat(this.current != null && image.token === this.current.token, '验证码已更新，请重新验证');
    requireThat(this.now() - this.created < 3 * 60 * 1000, '验证码已过期，请刷新');
    const points = Array.isArray(gesture?.points) ? gesture.points : [];
    const rates = Array.isArray(gesture?.rates) ? gesture.rates : [];
    const milliseconds = Number(gesture?.milliseconds);
    requireThat(
      points.length === (image.type === 1 ? 1 : 3) &&
        rates.length <= 50 &&
        Number.isInteger(milliseconds) &&
        milliseconds >= 0 &&
        milliseconds <= 180000,
      '请完成验证码操作',
    );
    for (const point of points) {
      const x = Number(point?.x);
      const y = Number(point?.y);
      requireThat(
        Number.isFinite(x) && Number.isFinite(y) && x >= 0 && x <= WIDTH && y >= 0 && y <= 1000,
        '验证码坐标无效，请重新操作',
      );
    }
    for (const rate of rates) {
      requireThat(
        Number.isFinite(Number(rate?.pointDiff)) && Number.isFinite(Number(rate?.timeDiff)) && Number(rate.timeDiff) >= 0,
        '验证码操作无效，请重新操作',
      );
    }
    this.current = null;
    const { packed, key } = this.packFn(
      {
        token: image.token,
        captchaType: image.type,
        points,
        rates,
        dragTime: milliseconds,
        time: this.now(),
        finger: this.finger,
      },
      this.appId,
    );
    const result = unwrap(await this.request(query('https://open.e.189.cn/gw/captcha/check.do', { ...packed, callback: CALLBACK })));
    const hex = jStr(result, 'data');
    requireThat(
      hex.length <= 32768 && hex.length % 32 === 0 && /^[A-Fa-f0-9]+$/.test(hex),
      '天翼验证码校验响应无效，请刷新',
    );
    let proof;
    try {
      const ciphertext = Buffer.from(hex, 'hex');
      proof = asJson(JSON.parse(aesCbc(false, ciphertext, key, key).toString('utf8')));
    } catch {
      throw new AppError('天翼验证码校验响应无效，请刷新');
    }
    requireThat(
      jInt(proof, 'captchaType') === image.type &&
        jStr(proof, 'token').length > 0 &&
        jStr(proof, 'validate').length > 0 &&
        jStr(proof, 'token').length <= 8192 &&
        jStr(proof, 'validate').length <= 8192,
      '天翼验证码校验尚未完成，请重新验证',
    );
    return { type: image.type, token: jStr(proof, 'token'), validate: jStr(proof, 'validate') };
  }
}

/** 壳回传的手势 JSON 解析（非法返回 null，详细校验交给 verify）。 */
function parseGesture(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const gesture = JSON.parse(value);
    if (!gesture || typeof gesture !== 'object') return null;
    return {
      points: gesture.points ?? [],
      rates: gesture.rates ?? [],
      milliseconds: gesture.milliseconds ?? 0,
    };
  } catch {
    return null;
  }
}

/**
 * 验证页 HTML（壳以 capture:'script' 打开并轮询 window.__dsTianyiGesture）：
 * 滑块拖动采样（offset/毫秒，50 点重采样，rates=点差/时差）与点选三连，均照
 * wenxi TianyiCaptchaDialog 的手势数学。
 * @param {{type: number, background: string, piece: string|null, instruction: string}} image
 * @returns {string} data:text/html;base64 URL
 */
function gesturePageUrl(image) {
  const piece = image.piece
    ? `<img id="piece" src="data:image/png;base64,${image.piece}" alt="">`
    : '';
  const html = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>安全验证</title>
<style>
body{margin:0;font-family:system-ui;background:#fff}
#wrap{width:310px;margin:24px auto;user-select:none;position:relative}
#bg{width:310px;display:block;border-radius:8px}
#piece{position:absolute;left:0;top:0;pointer-events:none}
#slider{position:relative;width:310px;height:44px;background:#eee;border-radius:8px;margin-top:12px;overflow:hidden}
#knob{position:absolute;left:0;top:0;width:44px;height:44px;background:#4a90d9;border-radius:8px;color:#fff;display:flex;align-items:center;justify-content:center}
#hint{text-align:center;font-size:13px;color:#666;margin-top:10px}
.dots{position:absolute;width:26px;height:26px;border-radius:50%;background:#4a90d9;color:#fff;font-size:13px;display:flex;align-items:center;justify-content:center;transform:translate(-50%,-50%)}
</style></head><body>
<div id="wrap">
<img id="bg" src="data:image/png;base64,${image.background}" alt="验证码">
${piece}
<div id="dots"></div>
${image.type === 1 ? '<div id="slider"><div id="knob">&gt;&gt;</div></div>' : ''}
<div id="hint"></div>
</div>
<script>
var TYPE = ${image.type};
var W = ${WIDTH};
var g = {points: [], rates: [], milliseconds: 0};
document.getElementById('hint').textContent = ${JSON.stringify(image.instruction)};
function samplesResample(samples) {
  if (samples.length <= 50) return samples.slice();
  var out = [];
  for (var i = 0; i < 50; i++) out.push(samples[Math.round(i * (samples.length - 1) / 49)]);
  return out;
}
function finish(points, samples, milliseconds) {
  var s = samplesResample(samples);
  var rates = [];
  for (var i = 0; i < s.length; i++) {
    rates.push({
      pointDiff: i === 0 ? 0 : Math.round(s[i][0] - s[i - 1][0]),
      timeDiff: i === 0 ? 0 : s[i][1] - s[i - 1][1]
    });
  }
  window.__dsTianyiGesture = {points: points, rates: rates, milliseconds: milliseconds};
  document.getElementById('hint').textContent = '已完成，正在提交…';
}
if (TYPE === 1) {
  var dragging = false, t0 = 0, startX = 0, samples = [];
  var knob = document.getElementById('knob'), slider = document.getElementById('slider');
  var offset = function (x) { return Math.max(0, Math.min(W - 44, x)); };
  function move(clientX) {
    if (!dragging) return;
    var p = offset(clientX - startX);
    knob.style.left = p + 'px';
    if (document.getElementById('piece')) document.getElementById('piece').style.left = p + 'px';
    samples.push([p, Date.now() - t0]);
  }
  slider.addEventListener('pointerdown', function (e) {
    dragging = true; t0 = Date.now();
    startX = e.clientX - parseFloat(knob.style.left || '0');
    samples = [[parseFloat(knob.style.left || '0'), 0]];
    e.preventDefault();
  });
  window.addEventListener('pointermove', function (e) { move(e.clientX); });
  window.addEventListener('pointerup', function (e) {
    if (!dragging) return;
    dragging = false;
    move(e.clientX);
    var ms = Date.now() - t0;
    finish([{x: parseFloat(knob.style.left || '0'), y: 0}], samples, ms);
  });
} else {
  var taps = [], t0 = 0, dots = document.getElementById('dots');
  document.getElementById('bg').addEventListener('pointerdown', function (e) {
    var rect = e.target.getBoundingClientRect();
    var x = Math.max(0, Math.min(310, e.clientX - rect.left));
    var y = Math.max(0, Math.min(1000, e.clientY - rect.top));
    if (taps.length === 0) t0 = Date.now();
    taps.push({x: x, y: y});
    var d = document.createElement('div');
    d.className = 'dots';
    d.style.left = (e.clientX - rect.left) + 'px';
    d.style.top = (e.clientY - rect.top) + 'px';
    d.textContent = taps.length;
    dots.appendChild(d);
    if (taps.length === 3) finish(taps.slice(), [], Date.now() - t0);
  });
}
</script></body></html>`;
  return `data:text/html;base64,${Buffer.from(html, 'utf8').toString('base64')}`;
}

/** 轮询验证页手势的采集脚本（capture:'script' 用）。 */
const GESTURE_SCRIPT =
  "(() => { const g = window.__dsTianyiGesture; return g ? JSON.stringify(g) : ''; })()";

module.exports = { TianyiCaptchaClient, pack, unwrap, parseGesture, gesturePageUrl, GESTURE_SCRIPT, CAPTCHA_PUBLIC_KEY };
