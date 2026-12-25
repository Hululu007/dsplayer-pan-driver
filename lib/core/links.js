'use strict';
// 对应 wenxi lib/domain/links.dart 里与网盘分享相关的最小子集：
// 提取码识别（_rawCode / _code）、_pathId / _queryId。各家 shareId 在驱动里实现。

const TAIL = String.raw`[^\s<>"'，。；！、【】《》「」“”‘’\u3000\u200b]+`;
const URLS = new RegExp(`https?://${TAIL}`, 'i');
const RAW_CODE = /[?&](?:pwd|pass|passcode|password)=([A-Za-z0-9]{4})/i;
const CODE = /(?:提取码|访问码|密码|口令|(?<![A-Za-z0-9_])pwd)\s*(?:为|是)?\s*[:：=]?\s*[【\[(（]?\s*([A-Za-z0-9]{1,12})/i;

/** 从一段文本里取第一个 http(s) 链接（已去除文案尾部标点）。 */
function firstUrl(text) {
  return URLS.exec(String(text ?? ''))?.[0] ?? '';
}

/** 链接 query 里的 4 位提取码（pwd / pass / passcode / password）。 */
function passcodeFromUrl(url) {
  return RAW_CODE.exec(String(url ?? ''))?.[1] ?? '';
}

/** 文案里的「提取码: xxxx」标签。 */
function passcodeFromText(text) {
  return CODE.exec(String(text ?? ''))?.[1] ?? '';
}

const CODE_KEYS = ['pwd', 'pass', 'passcode', 'password', 'accesscode'];
const isCodeValue = (value) =>
  /^[A-Za-z0-9]{1,12}$/.test(value) && !['http', 'https'].includes(value.toLowerCase());

/**
 * hash 路由 query 与裸 fragment 里的提取码（wenxi links.dart:349-377
 * _embeddedCode：键集逐个查 + 裸 fragment 短码；主 query 由
 * [passcodeFromUrl] 先行）。limit=4 时裸 fragment 只收 4 位。
 * @param {string} url @param {number} [limit]
 */
function embeddedCode(url, limit = 4) {
  for (const part of parts(url).slice(1)) {
    const lowered = {};
    for (const [k, v] of new URLSearchParams(part.search.replace(/^\?/, ''))) lowered[k.toLowerCase()] = v;
    for (const key of CODE_KEYS) {
      const value = lowered[key];
      if (value != null && isCodeValue(value)) return value.slice(0, limit);
    }
  }
  const fragment = (() => {
    try {
      return new URL(String(url ?? '')).hash.slice(1).trim();
    } catch {
      return '';
    }
  })();
  if (limit === 12 ? /^[A-Za-z0-9]{1,12}$/.test(fragment) : /^[A-Za-z0-9]{4}$/.test(fragment)) {
    return isCodeValue(fragment) ? fragment : '';
  }
  return '';
}

/**
 * 链接主体 + hash 路由两段（对应 wenxi links.dart:462-470 _parts）。
 * 路由段只纳入无 authority 的（纯路径/query；fragment 不带 scheme://——
 * 内嵌绝对 URL 是嵌套重定向地址，绝不从那里提 id）；裸 query（`pwd=x`
 * 无前导）以 '?'+fragment 形态解析。
 * @returns {URL[]}
 */
function parts(url) {
  const out = [];
  try {
    out.push(new URL(url));
  } catch {
    return out;
  }
  const fragment = out[0].hash.slice(1);
  if (fragment && !/^[a-z][a-z0-9+.-]*:\/\//i.test(fragment)) {
    const text = fragment.startsWith('/') || fragment.startsWith('?') ? fragment : `?${fragment}`;
    try {
      out.push(new URL(text, `${out[0].origin}/`));
    } catch {
      /* 非法 fragment 忽略 */
    }
  }
  return out;
}

/** @param {string} url @param {string} pattern 形如 /s/([A-Za-z0-9]+) */
function pathId(url, pattern) {
  const expression = new RegExp(`${pattern}(?=/|$)`);
  for (const part of parts(url)) {
    const value = expression.exec(part.pathname)?.[1];
    if (value !== undefined) return value;
  }
  return null;
}

/** @param {string} url @param {string} key */
function queryId(url, key) {
  for (const part of parts(url)) {
    for (const field of part.search.replace(/^\?/, '').split('&')) {
      const split = field.indexOf('=');
      if (split < 0 || field.slice(0, split) !== key) continue;
      try {
        const value = decodeURIComponent(field.slice(split + 1).replace(/\+/g, ' '));
        if (/^[A-Za-z0-9_-]+$/.test(value)) return value;
      } catch {
        continue;
      }
    }
  }
  return null;
}

module.exports = { firstUrl, passcodeFromUrl, passcodeFromText, embeddedCode, parts, pathId, queryId };
