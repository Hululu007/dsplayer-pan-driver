'use strict';
// 对应 wenxi lib/core/json.dart 的 AppException / require 与
// lib/domain/auth.dart 的 AccountLoginRequired。

class AppError extends Error {
  /**
   * @param {string} message
   * @param {{code?: string, retryable?: boolean, extra?: Record<string, unknown>}} [options]
   */
  constructor(message, options = {}) {
    super(message);
    this.name = 'AppError';
    this.code = options.code || 'app';
    this.retryable = options.retryable === true;
    this.extra = options.extra || {};
  }
}

/** 账号登录失效（需重新登录）。 */
class LoginRequired extends AppError {
  constructor(message) {
    super(message, { code: 'login_required' });
    this.name = 'LoginRequired';
  }
}

/**
 * 「壳帮忙」通道：服务遇到必须真实浏览器才能过的环节时抛出，
 * server 层转成 HTTP 409 + web 描述，壳开 WebView 采集后带 webResult 重发。
 */
class NeedWeb extends AppError {
  /** @param {Record<string, unknown>} web */
  constructor(web, message = '需要完成网页验证') {
    super(message, { code: 'need_web', extra: { web } });
    this.web = web;
    this.name = 'NeedWeb';
  }
}

/** 限频（探针专用，对应 ResourceLinkCheckLimited）。 */
class CheckLimited extends AppError {
  constructor() {
    super('网盘检测过于频繁', { code: 'rate_limited', retryable: true });
    this.name = 'CheckLimited';
  }
}

/** @param {boolean} condition @param {string} message */
function requireThat(condition, message) {
  if (!condition) throw new AppError(message);
}

module.exports = { AppError, LoginRequired, NeedWeb, CheckLimited, requireThat };
