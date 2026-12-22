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

/**
 * 链接主体 + hash 路由两段（对应 _parts：阿里云盘等把路径放在 # 后）。
 * @returns {URL[]}
 */
function parts(url) {
  const out = [];
  try {
    out.push(new URL(url));
  } catch {
    return out;
  }
  const hash = out[0].hash.slice(1);
  if (/^https?:\/\//i.test(hash)) {
    try {
      out.push(new URL(hash));
    } catch {
      /* 非法 hash 忽略 */
    }
  } else if (hash.startsWith('/')) {
    try {
      out.push(new URL(`${out[0].origin}${hash}`));
    } catch {
      /* 忽略 */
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

module.exports = { firstUrl, passcodeFromUrl, passcodeFromText, parts, pathId, queryId };
