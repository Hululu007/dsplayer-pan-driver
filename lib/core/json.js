'use strict';
// 对应 wenxi lib/core/json.dart（JsonRead 扩展 / asJson / objects / form / query）
// 与 lib/domain/models.dart 的 newId()。

/** @param {unknown} value @returns {Record<string, any>} */
function asJson(value) {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? /** @type {Record<string, any>} */ (value)
    : {};
}

/** @param {unknown} value @returns {Record<string, any>[]} */
function objects(value) {
  return Array.isArray(value)
    ? value.filter((v) => v && typeof v === 'object' && !Array.isArray(v))
    : [];
}

/** @param {any} o @param {string} key @param {string} [fallback] */
const jStr = (o, key, fallback = '') => {
  const v = asJson(o)[key];
  return v === null || v === undefined ? fallback : String(v);
};
/** 对应 Dart int.tryParse（radix 10）：可选正负号 + 纯数字，其余失败。 */
const INT_ONLY = /^[+-]?\d+$/;
const strictInt = (value) => {
  const text = String(value);
  return INT_ONLY.test(text) ? parseInt(text, 10) : NaN;
};

/** @param {any} o @param {string} key @param {number} [fallback] */
const jInt = (o, key, fallback = 0) => {
  const v = asJson(o)[key];
  if (typeof v === 'number') return Math.trunc(v);
  if (v === null || v === undefined) return fallback;
  const n = strictInt(v);
  return Number.isNaN(n) ? fallback : n;
};
/** @param {any} o @param {string} key @param {boolean} [fallback] */
const jBool = (o, key, fallback = false) => {
  const v = asJson(o)[key];
  if (v === true || v === 'true' || v === 1) return true;
  if (v === false || v === 'false' || v === 0) return false;
  return fallback;
};
const jObj = (o, key) => asJson(asJson(o)[key]);
const jList = (o, key) => objects(asJson(o)[key]);
const ifEmpty = (value, fallback) => (String(value ?? '').length ? value : fallback);

/** 对应 Uri.encodeQueryComponent（空格 → '+'，保留 -_.!~*'()，其余转义）。 */
function encodeQueryComponent(value) {
  return encodeURIComponent(String(value)).replace(/%20/g, '+');
}

/** @param {Record<string, any>} values */
function form(values) {
  const parts = [];
  for (const [key, raw] of Object.entries(values)) {
    for (const v of Array.isArray(raw) ? raw : [raw]) {
      parts.push(
        `${encodeQueryComponent(key)}=${encodeQueryComponent(v === null || v === undefined ? '' : v)}`,
      );
    }
  }
  return parts.join('&');
}

/** @param {string} base @param {Record<string, any>} values */
function query(base, values) {
  return `${base}${base.includes('?') ? '&' : '?'}${form(values)}`;
}

/** UUID v4（对应 models.dart newId）。 */
function newId() {
  const b = require('node:crypto').randomBytes(16);
  b[6] = (b[6] & 15) | 64;
  b[8] = (b[8] & 63) | 128;
  const s = b.toString('hex');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** 对应 int.tryParse：解析失败返回 null（Dart 侧用 `!= null` 判有效）。 */
const tryInt = (value) => {
  if (typeof value === 'number') return Math.trunc(value);
  if (value === null || value === undefined) return null;
  const n = strictInt(value);
  return Number.isNaN(n) ? null : n;
};

module.exports = {
  asJson,
  objects,
  jStr,
  jInt,
  tryInt,
  jBool,
  jObj,
  jList,
  ifEmpty,
  form,
  query,
  newId,
  sleep,
};
