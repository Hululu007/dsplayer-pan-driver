'use strict';
// 登录进行中的临时会话（flow）存内存：对应 wenxi 里 _QuarkLoginAttempt 这类
// 「每次登录一个独立 cookie 罐」的生命周期。服务不落盘凭据，flow 完成即删。

const DEFAULT_TTL_MS = 10 * 60 * 1000;

class Flows {
  constructor(now = Date.now) {
    this.now = now;
    /** @type {Map<string, {expiresAt: number, data: any}>} */
    this.map = new Map();
    this.timer = setInterval(() => this.sweep(), 60 * 1000);
    if (this.timer.unref) this.timer.unref();
  }

  /** @returns {string} flowId */
  create(data, ttlMs = DEFAULT_TTL_MS) {
    const id = require('node:crypto').randomBytes(16).toString('hex');
    this.map.set(id, { expiresAt: this.now() + ttlMs, data });
    return id;
  }

  get(id) {
    const entry = id ? this.map.get(id) : undefined;
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.map.delete(id);
      return undefined;
    }
    return entry.data;
  }

  touch(id, ttlMs = DEFAULT_TTL_MS) {
    const entry = id ? this.map.get(id) : undefined;
    if (entry) entry.expiresAt = this.now() + ttlMs;
  }

  delete(id) {
    if (id) {
      const data = this.map.get(id);
      this.map.delete(id);
      return data;
    }
    return undefined;
  }

  sweep() {
    const now = this.now();
    for (const [id, entry] of this.map) {
      if (entry.expiresAt <= now) this.map.delete(id);
    }
  }
}

module.exports = { Flows };
