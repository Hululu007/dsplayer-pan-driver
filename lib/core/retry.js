'use strict';
// 对应 wenxi lib/data/http_retry.dart 的 ReadRetryScope / RetryingJsonHttp：
// 一次「取链准备」操作内的所有读请求共享一份重试预算（默认 64 次，与
// cloud_repository.dart:1098 的 defaultDownloadRetries 一致；可用环境变量
// PAN_DRIVER_READ_RETRIES 调小）。退避 2/5/10s，retry-after 更长则听服务端。
// 只重试 408/425/429/500/502/503/504 与网络错误；写请求不重试。

const { AsyncLocalStorage } = require('node:async_hooks');
const { sleep } = require('./json');

const TRANSIENT_STATUSES = new Set([408, 425, 429, 500, 502, 503, 504]);
const NORMAL_DELAYS_S = [2, 5, 10];

const envRetries = parseInt(process.env.PAN_DRIVER_READ_RETRIES ?? '', 10);
const MAX_RETRIES = 64;
const DEFAULT_RETRIES = Number.isNaN(envRetries) ? MAX_RETRIES : Math.min(Math.max(0, envRetries), MAX_RETRIES);

const storage = new AsyncLocalStorage();

function retryAfterMs(value) {
  const text = String(value ?? '').trim();
  if (/^\d+$/.test(text)) return parseInt(text, 10) * 1000;
  const t = Date.parse(text);
  return Number.isNaN(t) ? null : Math.max(0, t - Date.now());
}

class ReadRetryScope {
  /**
   * @param {{retries?: number, onRetry?: (attempt: {number: number, delayMs: number, failure: any}) => Promise<void>|void}} [options]
   */
  constructor({ retries = DEFAULT_RETRIES, onRetry = null } = {}) {
    // 对应 wenxi retries.clamp(0, maxDownloadRetries=64)
    this.retries = Math.min(Math.max(0, retries), MAX_RETRIES);
    this.onRetry = onRetry;
    this.attempts = 0;
  }

  /** @template T @param {() => Promise<T>} action */
  run(action) {
    return storage.run(this, action);
  }

  /** @param {() => Promise<import('./http').HttpResult>} request */
  async execute(request) {
    for (;;) {
      let failure;
      try {
        const response = await request();
        if (!TRANSIENT_STATUSES.has(response.status)) return response;
        failure = {
          retryable: true,
          status: response.status,
          retryAfter: response.header('retry-after'),
          message:
            response.status === 429
              ? '服务器请求过于频繁，请稍后重试'
              : `服务暂时不可用（HTTP ${response.status}），请稍后重试`,
        };
      } catch (e) {
        if (e && (e.code === 'network' || e.code === 'timeout')) failure = { ...e, retryable: true };
        else throw e;
      }
      if (!failure.retryable || this.attempts >= this.retries) {
        if (failure instanceof Error) throw failure;
        throw Object.assign(new Error(failure.message), { code: 'transient', retryable: true, status: failure.status });
      }
      const normal = NORMAL_DELAYS_S[Math.min(this.attempts, 2)] * 1000;
      const server = retryAfterMs(failure.retryAfter);
      const delayMs = server !== null && server > normal ? server : normal;
      this.attempts += 1;
      await this.onRetry?.({ number: this.attempts, delayMs, failure });
      await sleep(delayMs);
    }
  }
}

/** 当前操作若有重试预算则包一层；否则原样发送。 @template T @param {() => Promise<T>} send */
const guarded = (send) => {
  const scope = storage.getStore();
  return scope ? scope.execute(send) : send();
};

/** 自带兜底路线的请求先只试一次再换路线（对应 ReadRetryScope.withoutRetries）。 @template T @param {() => Promise<T>} action */
const withoutRetries = (action) => storage.run(undefined, action);

/** 当前操作是否在重试预算内（对应 ReadRetryScope.current 的真值判定）。 */
const inRetryScope = () => storage.getStore() != null;

module.exports = { ReadRetryScope, guarded, withoutRetries, inRetryScope, DEFAULT_RETRIES };
