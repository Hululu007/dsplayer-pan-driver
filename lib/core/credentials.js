'use strict';
// 对应 wenxi lib/domain/auth.dart 的 LoginCredentials.cookiePairs / mergeCookies。
// 各家的 plausible / normalize / candidate 在各自驱动文件里实现。

const CONTROL = /[\x00-\x1f\x7f-\x9f]/;

/** "a=1; b=2" → {a:'1', b:'2'}（首个出现的键优先）。 */
function cookiePairs(raw) {
  /** @type {Record<string, string>} */
  const result = {};
  for (const part of String(raw ?? '')
    .trim()
    .replace(/^cookie:/i, '')
    .split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0) continue;
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (name && value && !(name in result)) result[name] = value;
  }
  return result;
}

/** @param {string[]} values */
function mergeCookies(values) {
  const pairs = {};
  for (const raw of values) {
    for (const [k, v] of Object.entries(cookiePairs(raw))) {
      if (!(k in pairs)) pairs[k] = v;
    }
  }
  return Object.entries(pairs)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

module.exports = { cookiePairs, mergeCookies, CONTROL };
