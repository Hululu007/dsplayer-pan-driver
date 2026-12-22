'use strict';
// 对应 wenxi lib/data/http.dart 的 HttpResult / JsonHttp.request / peek。
// 超时默认 30s（wenxi DioJsonHttp 20/30/45s 的接收超时量级）；重定向语义对齐
// Dart HttpClient：默认跟随、最多 5 跳、301/302 的 POST 与 303 改 GET、头原样保留。

const { AppError } = require('./errors');

const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const DEFAULT_MAX_BYTES = 32 * 1024 * 1024;

class HttpResult {
  /**
   * @param {number} status
   * @param {string} body
   * @param {Record<string, string[]>} headers 键小写
   */
  constructor(status, body, headers = {}) {
    this.status = status;
    this.body = body;
    this.headers = headers;
  }

  get successful() {
    return this.status >= 200 && this.status < 300;
  }

  /** @param {string} key */
  header(key) {
    const v = this.headers[key.toLowerCase()];
    return Array.isArray(v) ? (v[0] ?? '') : (v ?? '');
  }

  /** @returns {string[]} */
  setCookies() {
    return this.headers['set-cookie'] ?? [];
  }

  /** 解析为对象；非对象或非法 JSON 抛 AppError（对应 HttpResult.json）。 */
  get json() {
    let value;
    try {
      value = JSON.parse(this.body);
    } catch {
      throw new AppError(`服务响应不是有效 JSON（HTTP ${this.status}）`);
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new AppError('服务响应格式错误');
    }
    return value;
  }
}

/** @param {Record<string, string>} headers @param {string} name */
const hasHeader = (headers, name) =>
  Object.keys(headers).some((k) => k.toLowerCase() === name.toLowerCase());

/** @param {Headers} headers */
function flattenHeaders(headers) {
  /** @type {Record<string, string[]>} */
  const out = {};
  headers.forEach((value, key) => {
    const k = key.toLowerCase();
    (out[k] ??= []).push(value);
  });
  // undici 在 Node ≥19.7 提供 getSetCookie；旧实现把多个 Set-Cookie 合并成一行
  if (typeof headers.getSetCookie === 'function') {
    const cookies = headers.getSetCookie();
    if (cookies.length) out['set-cookie'] = cookies;
  }
  return out;
}

/**
 * @param {Response} res
 * @param {number} maxBytes 超过即中断并抛错
 */
async function readAll(res, maxBytes) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new AppError('响应体过大', { code: 'response_too_large' });
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/** 只读前 maxBytes 字节即取消（对应 peek 的 take(maxBytes - bytes.length)）。 */
async function readPrefix(res, maxBytes) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    const take = Math.min(value.byteLength, maxBytes - total);
    chunks.push(Buffer.from(value.subarray(0, take)));
    total += take;
    if (total >= maxBytes) {
      await reader.cancel().catch(() => {});
      break;
    }
  }
  return Buffer.concat(chunks);
}

/**
 * @param {string} method
 * @param {string} url
 * @param {{body?: any, headers?: Record<string, string>, contentType?: string,
 *          followRedirects?: boolean, timeout?: number, maxBytes?: number, prefixOnly?: boolean}} [options]
 * @returns {Promise<HttpResult>}
 */
async function request(method, url, options = {}) {
  const {
    body,
    headers = {},
    contentType,
    followRedirects = true,
    timeout = 30000,
    maxBytes = DEFAULT_MAX_BYTES,
    prefixOnly = false,
  } = options;
  let currentUrl = url;
  let currentMethod = method.toUpperCase();
  let currentBody = body;
  const currentHeaders = {};
  // 空字符串值的头不发送（对应 DioJsonHttp.request 的 if (e.value.isNotEmpty)）
  for (const [k, v] of Object.entries(headers)) {
    if (v !== '') currentHeaders[k] = v;
  }
  if (
    contentType &&
    currentBody !== undefined &&
    currentBody !== null &&
    !hasHeader(currentHeaders, 'content-type')
  ) {
    currentHeaders['Content-Type'] = contentType;
  }
  if (!hasHeader(currentHeaders, 'accept-encoding')) {
    currentHeaders['Accept-Encoding'] = 'identity';
  }

  // 对应 DioJsonHttp.request 的地址校验（http.dart:448-455）
  let target;
  try {
    target = new URL(currentUrl);
  } catch {
    target = null;
  }
  if (
    !target ||
    !['http:', 'https:'].includes(target.protocol) ||
    !target.hostname ||
    target.username ||
    target.password
  ) {
    throw new AppError('请求地址无效');
  }

  let redirects = 0;
  for (;;) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const init = /** @type {RequestInit} */ ({
        method: currentMethod,
        headers: currentHeaders,
        redirect: 'manual',
        signal: controller.signal,
      });
      if (currentBody !== undefined && currentBody !== null && currentMethod !== 'GET' && currentMethod !== 'HEAD') {
        init.body = typeof currentBody === 'string' || Buffer.isBuffer(currentBody) ? currentBody : String(currentBody);
      }
      const res = await fetch(currentUrl, init);
      const location = res.headers.get('location');
      if (followRedirects && REDIRECT_STATUSES.has(res.status) && location) {
        await res.body?.cancel().catch(() => {});
        if (++redirects > MAX_REDIRECTS) {
          throw new AppError('重定向次数过多', { code: 'too_many_redirects' });
        }
        const next = new URL(location, currentUrl).toString();
        if ((res.status === 303 && currentMethod !== 'HEAD') || ((res.status === 301 || res.status === 302) && currentMethod === 'POST')) {
          currentMethod = 'GET';
          currentBody = undefined;
          for (const k of Object.keys(currentHeaders)) {
            if (k.toLowerCase() === 'content-length' || k.toLowerCase() === 'content-type') delete currentHeaders[k];
          }
        }
        currentUrl = next;
        continue;
      }
      const bytes = prefixOnly ? await readPrefix(res, maxBytes) : await readAll(res, maxBytes);
      return new HttpResult(res.status, new TextDecoder('utf-8').decode(bytes), flattenHeaders(res.headers));
    } catch (e) {
      if (e instanceof AppError) throw e;
      const aborted = controller.signal.aborted;
      throw new AppError(aborted ? '网络请求超时' : `网络请求失败：${e?.message ?? e}`, {
        code: aborted ? 'timeout' : 'network',
        retryable: true,
      });
    } finally {
      clearTimeout(timer);
    }
  }
}

// 便捷方法一律经由 module.exports.request 分发，保证替身（测试 / 调试）对全部入口生效
const get = (...args) => module.exports.request('GET', ...args);
const postJson = (url, body, headers = {}, options = {}) =>
  module.exports.request('POST', url, { ...options, headers, body: JSON.stringify(body), contentType: 'application/json; charset=utf-8' });
const postForm = (url, body, headers = {}, options = {}) =>
  module.exports.request('POST', url, { ...options, headers, body, contentType: 'application/x-www-form-urlencoded; charset=utf-8' });

/**
 * 带 Range 的限量读取（对应 JsonHttp.peek）。
 * @param {string} url
 * @param {Record<string, string>} headers
 * @param {{maxBytes?: number, followRedirects?: boolean, timeout?: number}} [options]
 */
const peek = (url, headers = {}, { maxBytes = 8192, followRedirects = true, timeout = 30000 } = {}) =>
  request('GET', url, {
    headers: { ...headers, Range: `bytes=0-${maxBytes - 1}` },
    followRedirects,
    maxBytes,
    prefixOnly: true,
    timeout,
  });

module.exports = { HttpResult, request, get, postJson, postForm, peek };
