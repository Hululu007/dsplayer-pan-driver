'use strict';
// 对应 wenxi lib/data/resource_link_probe.dart 的 _ProbeHttp 与状态映射辅助
// （_message / _flag / _failure / _error / _files）。匿名、只读、直连官网。

const { AppError, CheckLimited, requireThat } = require('./errors');
const http = require('./http');
const { jStr, jInt, asJson } = require('./json');

const WEB_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36';
const MAX_BYTES = 128 * 1024;

/** 探针对外状态（直接是壳 fm.pan.check 契约里的 state 值）。 */
const STATE = {
  VALID: 'ok',
  INVALID: 'bad',
  LOCKED: 'locked',
  UNKNOWN: 'uncertain',
  UNSUPPORTED: 'unsupported',
};

/** 每个请求真实超时 + 限量读取；独立客户端，绝不带用户账号 Cookie。 */
class ProbeHttp {
  /** @param {number} [requestTimeout=6000] 单请求毫秒 */
  constructor(requestTimeout = 6000) {
    this.requestTimeout = requestTimeout;
  }

  /**
   * @param {string} url
   * @param {{body?: string|null, headers?: Record<string, string>, contentType?: string}} [options]
   */
  async request(url, { body = null, headers = {}, contentType } = {}) {
    const requestHeaders = { 'User-Agent': WEB_UA, Accept: 'application/json', ...headers };
    const method = body === null ? 'GET' : 'POST';
    const result = await http.request(method, url, {
      body: body === null ? undefined : body,
      headers: requestHeaders,
      contentType: body === null ? undefined : contentType,
      followRedirects: false,
      timeout: this.requestTimeout,
      maxBytes: MAX_BYTES,
    });
    if (result.status === 429) throw new CheckLimited();
    // 登录页、被下线的 API 路由或 WAF 页不等于分享已死
    requireThat(![401, 403].includes(result.status) && result.status < 500, '网盘暂时限制访问');
    requireThat(Buffer.byteLength(result.body) <= MAX_BYTES, '网盘检测响应过大');
    return result;
  }

  /**
   * @param {string} url
   * @param {{body?: any, headers?: Record<string, string>}} [options] body 为 null 表示 GET，否则 JSON 编码后 POST
   */
  async json(url, { body = null, headers = {} } = {}) {
    const encoded = body === null ? null : typeof body === 'string' ? body : JSON.stringify(body);
    const response = await this.request(url, {
      body: encoded,
      headers,
      contentType: encoded === null ? undefined : 'application/json; charset=utf-8',
    });
    requireThat(response.successful || [400, 404].includes(response.status), '网盘检测暂不可用');
    const value = JSON.parse(response.body);
    requireThat(value && typeof value === 'object' && !Array.isArray(value), '网盘检测响应格式无效');
    return { ...value, _probe_http_status: response.status };
  }
}

function message(value) {
  return ['message', 'msg', 'errmsg', 'error_description', 'error', 'desc']
    .map((k) => jStr(value, k))
    .filter((s) => s.length)
    .join(' ');
}

/** @param {unknown} value */
const flag = (value) => [true, 1, '1', 'true'].includes(/** @type {any} */ (value));

/**
 * @param {string} code
 * @param {string} msg
 * @param {{locked?: Set<string>, invalid?: Set<string>}} [sets]
 * @returns {'ok'|'bad'|'locked'|'uncertain'}
 */
function failure(code, msg, { locked = new Set(), invalid = new Set() } = {}) {
  const text = `${code} ${msg}`.toLowerCase();
  if (code === '429' || code === '100011' || /频繁|too many requests|rate.?limit|frequency/.test(text)) {
    throw new CheckLimited();
  }
  // 访问限制优先于「password」「expired」这类错误词
  if (/captcha|验证码|人机|风控|安全验证|登录|令牌|凭据|login|unauth|access.?token|invalid.?token|token.*expired/.test(text)) {
    return STATE.UNKNOWN;
  }
  if (locked.has(code) || /提取码|访问码|访问密码|密码错误|password|pass.?code|accesscode|pwdnotmatch/.test(text)) {
    return STATE.LOCKED;
  }
  if (
    invalid.has(code) ||
    /(?:分享(?:链接|文件|内容)?|链接|文件|资源)(?:已(?:经)?(?:被)?|被)?(?:不存在|取消|删除|失效|过期)|分享已关闭|文件没有被分享|share[._ ]?(?:link[._ ]?)?(?:not[._ ]?found|expired|cancelled|canceled|deleted)|file[._ ]?not[._ ]?found|share_id invalid/.test(
      text,
    )
  ) {
    return STATE.INVALID;
  }
  return STATE.UNKNOWN;
}

/**
 * @param {Record<string, any>} value
 * @param {{field?: string, success?: Set<string>, locked?: Set<string>, invalid?: Set<string>}} [options]
 * @returns {string|null} null = 无错误
 */
function error(value, { field = 'code', success = new Set(['', '0']), locked, invalid } = {}) {
  const code = jStr(value, field);
  if (success.has(code) && value.success !== false && jStr(value, 'error').length === 0) {
    return jInt(value, '_probe_http_status') >= 400 ? STATE.UNKNOWN : null;
  }
  return failure(code, message(value), { locked, invalid });
}

/** @param {unknown} value @param {Set<string>} [ids] */
function files(value, ids = new Set(['fid', 'file_id', 'fileId', 'FileId', 'id'])) {
  if (!Array.isArray(value) || value.some((item) => !(item && typeof item === 'object' && !Array.isArray(item)))) {
    return STATE.UNKNOWN;
  }
  if (value.length === 0) return STATE.INVALID;
  return value.some((item) => [...ids].some((key) => jStr(asJson(item), key).length))
    ? STATE.VALID
    : STATE.UNKNOWN;
}

/** 单次检测的总预算 16s（对应 LocalResourceLinkCheckApi.timeout）。 */
const CHECK_BUDGET_MS = 16000;

/**
 * @param {(probe: ProbeHttp) => Promise<string>} run
 * @returns {Promise<string>} STATE 值
 */
async function withBudget(run) {
  let timer;
  try {
    return await Promise.race([
      run(new ProbeHttp()),
      new Promise((resolve) => {
        timer = setTimeout(() => resolve(STATE.UNKNOWN), CHECK_BUDGET_MS);
      }),
    ]);
  } catch (e) {
    // 限频 / 网络失败 / 暂不可用：一律「不确定」，绝不误判成失效
    return STATE.UNKNOWN;
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { ProbeHttp, STATE, message, flag, failure, error, files, withBudget, AppError };
