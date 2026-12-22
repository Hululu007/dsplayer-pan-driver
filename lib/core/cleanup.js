'use strict';
// 转存临时目录的清理登记（对应 wenxi 的 stageCleanup / DownloadCleanup：转存前先登记，
// 失败立即清，成功则留给调用方在用完后清）。持久化到数据目录（非凭据），
// 服务重启后补清超期项，避免临时目录在用户网盘里堆积。

const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const http = require('./http');
const { jStr, jInt } = require('./json');

const STALE_MS = 24 * 60 * 60 * 1000;

class CleanupRegistry {
  /**
   * @param {string|null} dataDir 为 null 则只在内存里登记
   * @param {() => number} [now]
   */
  constructor(dataDir, now = Date.now) {
    this.file = dataDir ? path.join(dataDir, 'pending-cleanup.json') : null;
    this.now = now;
    /** @type {null | ((cleanup: any) => Promise<void>)} {drive, args} 形态的清理执行器 */
    this.resolver = null;
    /** @type {Map<string, {cleanup: any, createdAt: number}>} */
    this.pending = new Map();
    if (this.file && fs.existsSync(this.file)) {
      try {
        const list = JSON.parse(fs.readFileSync(this.file, 'utf8'));
        if (Array.isArray(list)) {
          for (const entry of list) {
            if (entry?.token && entry.cleanup) this.pending.set(entry.token, entry);
          }
        }
      } catch {
        /* 损坏的登记文件按空处理 */
      }
    }
  }

  persist() {
    if (!this.file) return;
    try {
      fs.writeFileSync(this.file, JSON.stringify([...this.pending.values()]));
    } catch {
      /* 写不进去不影响本次操作 */
    }
  }

  /** @param {any} cleanup @returns {string} token */
  stage(cleanup) {
    const token = randomBytes(12).toString('hex');
    this.pending.set(token, { token, cleanup, createdAt: this.now() });
    this.persist();
    return token;
  }

  unstage(token) {
    if (this.pending.delete(token)) this.persist();
  }

  /**
   * 执行一条清理。两种形态（见 docs/DRIVER-CONTRACT.md §六）：
   *  - {drive, args}：该家专用，交给 resolver 调对应驱动的 runCleanup(args)
   *  - {method?, url, body?, headers, contentType?}：一条 HTTP 请求即完成删除
   */
  async run(cleanup) {
    if (cleanup.drive) {
      if (!this.resolver) throw new Error(`未装配清理执行器：${cleanup.drive}`);
      await this.resolver(cleanup);
      return;
    }
    const method = cleanup.method ?? 'POST';
    const result = await http.request(method, cleanup.url, {
      body: cleanup.body,
      headers: cleanup.headers,
      contentType: method === 'GET' || cleanup.body === undefined ? undefined : (cleanup.contentType ?? 'application/json; charset=utf-8'),
    });
    let json = {};
    try {
      json = result.json;
    } catch {
      json = {};
    }
    const status = jInt(json, 'status');
    const code = jInt(json, 'code');
    if (!result.successful || (status !== 0 && status !== 200) || ('code' in json && code !== 0)) {
      throw new Error(`清理临时目录失败（HTTP ${result.status} ${jStr(json, 'message')})`.trim());
    }
  }

  /** @param {string} token */
  async runToken(token) {
    const entry = this.pending.get(token);
    if (!entry) return false;
    await this.run(entry.cleanup);
    this.unstage(token);
    return true;
  }

  /** 启动补清：只清超期项，避免误删正在播放的临时目录。 */
  async sweepStale() {
    const now = this.now();
    for (const [token, entry] of [...this.pending]) {
      if (now - entry.createdAt < STALE_MS) continue;
      try {
        await this.run(entry.cleanup);
        this.unstage(token);
      } catch {
        /* 下次再试 */
      }
    }
  }
}

module.exports = { CleanupRegistry };
