'use strict';
// dsplayer-pan-driver 服务入口。本机回环 HTTP，凭据随请求下发、服务不落盘凭据。
// 进程由 DsPlayer 的服务类插件机制（市场 type=server）拉起：
//   PORT              监听端口（server.json 声明；缺省 0 = 系统分配）
//   PAN_DRIVER_TOKEN  鉴权令牌；缺省随机生成。两种情况都写入 <数据目录>/token，由壳读取
//   PAN_DRIVER_DATA   数据目录（server.json 里写 __filesDir__/pan-driver 占位符），
//                     存 token 与待清理的临时目录登记，不含任何凭据

const nodeHttp = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, timingSafeEqual } = require('node:crypto');
const { AppError, NeedWeb, LoginRequired, CheckLimited } = require('./lib/core/errors');
const { Flows } = require('./lib/core/flows');
const { CleanupRegistry } = require('./lib/core/cleanup');
const { ReadRetryScope } = require('./lib/core/retry');
const { createDrivers, canonical, ORDER } = require('./lib/drivers');

const NAME = 'dsplayer-pan-driver';
const VERSION = require('./package.json').version;
const HOST = '127.0.0.1';
const MAX_BODY = 4 * 1024 * 1024;
const CHECK_CONCURRENCY = 4;

const STATE_SUMMARY = {
  ok: '分享有效',
  bad: '分享已失效',
  locked: '需要提取码',
  uncertain: '无法确认',
  unsupported: '暂不支持',
};

/** @param {Error} e */
function statusOf(e) {
  if (e instanceof NeedWeb) return 409;
  if (e instanceof LoginRequired || e.code === 'login_required') return 401;
  if (e instanceof CheckLimited || e.code === 'rate_limited') return 429;
  if (e.code === 'timeout') return 504;
  if (e.code === 'network' || e.code === 'transient') return 502;
  if (e.code === 'response_too_large' || e.code === 'too_many_redirects') return 502;
  if (e instanceof AppError) return 400;
  return 500;
}

class PanDriverServer {
  /** @param {{now?: () => number}} [options] */
  constructor(options = {}) {
    const now = options.now ?? Date.now;
    this.now = now;
    this.flows = new Flows(now);
    this.cleanups = new CleanupRegistry(process.env.PAN_DRIVER_DATA || null, now);
    this.drivers = createDrivers({
      now,
      stageCleanup: (cleanup) => this.cleanups.stage(cleanup),
      runCleanup: async (cleanup) => {
        if (cleanup.token) await this.cleanups.runToken(cleanup.token);
        else await this.cleanups.run(cleanup);
      },
    });
    // 各家专用的临时目录清理：{drive, args} 交给对应驱动执行
    this.cleanups.resolver = async (cleanup) => {
      const d = this.drivers[cleanup.drive];
      if (!d || typeof d.runCleanup !== 'function') {
        throw new Error(`该驱动不支持清理：${cleanup.drive}`);
      }
      await d.runCleanup(cleanup.args);
    };
    this.server = nodeHttp.createServer((req, res) => {
      this.handle(req, res).catch((e) => this.sendError(res, e));
    });
  }

  listen(port) {
    return new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, HOST, () => resolve(/** @type {import('node:net').AddressInfo} */ (this.server.address()).port));
    });
  }

  close() {
    return new Promise((resolve) => this.server.close(() => resolve()));
  }

  // ───────── HTTP 基础 ─────────

  token() {
    return process.env.PAN_DRIVER_TOKEN || this.generatedToken;
  }

  authorized(req) {
    const token = this.token();
    const header = String(req.headers.authorization ?? '');
    const presented = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    const a = Buffer.from(presented);
    const b = Buffer.from(token);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  /**
   * @param {import('node:http').ServerResponse} res
   * @param {number} status
   * @param {any} payload
   */
  send(res, status, payload) {
    const text = JSON.stringify(payload);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(text),
      'Cache-Control': 'no-store',
    });
    res.end(text);
  }

  sendError(res, e) {
    const status = statusOf(e);
    const payload = { ok: false, error: { code: e.code || 'internal', message: e.message || String(e), retryable: e.retryable === true } };
    if (e instanceof NeedWeb) {
      payload.web = e.web;
    }
    if (status >= 500) console.error(`[pan-driver] ${e.code || 'internal'} ${e.message}`);
    if (res.headersSent) {
      res.end();
      return;
    }
    this.send(res, status, payload);
  }

  /** @param {import('node:http').IncomingMessage} req */
  readJson(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > MAX_BODY) {
          reject(new AppError('请求体过大', { code: 'payload_too_large' }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8').trim();
        if (!text) return resolve({});
        try {
          const value = JSON.parse(text);
          if (!value || typeof value !== 'object' || Array.isArray(value)) {
            return reject(new AppError('请求体必须是 JSON 对象', { code: 'bad_request' }));
          }
          resolve(value);
        } catch {
          reject(new AppError('请求体不是有效 JSON', { code: 'bad_request' }));
        }
      });
      req.on('error', () => reject(new AppError('请求读取失败', { code: 'bad_request' })));
    });
  }

  /** @param {import('node:http').IncomingMessage} req @param {import('node:http').ServerResponse} res */
  async handle(req, res) {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const route = `${req.method ?? 'GET'} ${url.pathname}`;
    if (route === 'GET /health') return this.send(res, 200, this.health());
    if (!this.authorized(req)) {
      return this.send(res, 401, { ok: false, error: { code: 'unauthorized', message: '令牌无效', retryable: false } });
    }
    if (route === 'GET /drives') return this.send(res, 200, { ok: true, data: this.listDrives() });

    // /drives/:id/…
    const drive = /^\/drives\/([a-z0-9]+)\/(login\/start|login\/poll|probe|list|file_url)$/.exec(url.pathname);
    if (drive) {
      const d = this.drivers[drive[1]];
      if (!d) throw new AppError(`未安装该网盘驱动：${drive[1]}`, { code: 'unknown_drive' });
      if (req.method !== 'POST') throw new AppError('方法不允许', { code: 'method_not_allowed' });
      const body = await this.readJson(req);
      const data = await this.driveCall(d, drive[2], body);
      return this.send(res, 200, { ok: true, data });
    }

    const pan = /^\/pan\/(check|share\/resolve|share\/list|share\/file_url|cleanup)$/.exec(url.pathname);
    if (pan) {
      if (req.method !== 'POST') throw new AppError('方法不允许', { code: 'method_not_allowed' });
      const body = await this.readJson(req);
      const data = await this.panCall(pan[1], body);
      return this.send(res, 200, { ok: true, data });
    }
    throw new AppError('接口不存在', { code: 'not_found' });
  }

  /** 按固定展示顺序列出驱动（数字键在对象里会排到最前，不能直接 Object.values）。 */
  ordered() {
    return ORDER.map((id) => this.drivers[id]).filter(Boolean);
  }

  health() {
    return {
      ok: true,
      data: {
        name: NAME,
        version: VERSION,
        drives: this.ordered().map((d) => {
          const m = d.meta();
          return { id: m.id, version: m.version };
        }),
      },
    };
  }

  listDrives() {
    return this.ordered().map((d) => ({ ...d.meta(), webLogin: d.webLogin ? d.webLogin() : null }));
  }

  // ───────── /drives/:id ─────────

  /** @param {any} body @returns {Record<string, any>|null} */
  static authOf(body) {
    return body.auth && typeof body.auth === 'object' ? body.auth : null;
  }

  /**
   * @param {any} d
   * @param {string} action
   * @param {any} body
   */
  async driveCall(d, action, body) {
    const auth = PanDriverServer.authOf(body);
    switch (action) {
      case 'login/start': {
        const data = {};
        const flowId = this.flows.create({ driveId: d.meta().id, data });
        return this.stepOut(flowId, await d.loginStart({ mode: String(body.mode ?? ''), input: body.input ?? {}, data }));
      }
      case 'login/poll': {
        const flow = this.flows.get(String(body.flowId ?? ''));
        if (!flow || flow.driveId !== d.meta().id) {
          throw new AppError('登录会话已过期，请重新开始', { code: 'flow_expired' });
        }
        this.flows.touch(String(body.flowId));
        return this.stepOut(String(body.flowId), await d.loginPoll({ input: body.input ?? {}, data: flow.data }));
      }
      case 'probe':
        return d.probe({ auth });
      case 'list':
        return d.personalList({ parent: String(body.parent ?? '0'), auth });
      case 'file_url':
        return this.withRetry(() => d.personalFileUrl({ file: body.file ?? {}, auth, forPlayback: body.forPlayback === true }));
      default:
        throw new AppError('接口不存在', { code: 'not_found' });
    }
  }

  /** step → 对外载荷；web 步骤转成 NeedWeb（HTTP 409），done 步骤结束 flow。 */
  stepOut(flowId, step) {
    if (step.kind === 'web') {
      throw new NeedWeb({ flowId, ...step.web }, step.message);
    }
    if (step.kind === 'done') {
      this.flows.delete(flowId);
      return { kind: 'done', flowId, credentials: step.credentials, account: step.account ?? null };
    }
    return { flowId, ...step };
  }

  // ───────── /pan ─────────

  /** 取链准备操作内共享一份读请求重试预算（对应 cloud_repository 的 preparation scope）。 */
  withRetry(action) {
    return new ReadRetryScope().run(action);
  }

  /**
   * @param {any} d
   * @param {string} type
   * @param {any} body
   */
  async shareCall(d, type, body) {
    const auth = PanDriverServer.authOf(body);
    switch (type) {
      case 'resolve':
        // webResult：分享解析遇到托管验证（如城通 altcha/turnstile）时，壳采集后带回来的结果
        return d.shareResolve({ url: String(body.url ?? ''), password: String(body.password ?? ''), auth, webResult: body.webResult ?? null });
      case 'list':
        return d.shareList({ share: body.share ?? {}, parent: String(body.parent ?? ''), auth });
      case 'file_url':
        return this.withRetry(() =>
          d.shareFileUrl({ share: body.share ?? {}, file: body.file ?? {}, auth, forPlayback: body.forPlayback !== false }),
        );
      default:
        throw new AppError('接口不存在', { code: 'not_found' });
    }
  }

  /** @param {string} action @param {any} body */
  async panCall(action, body) {
    if (action === 'cleanup') {
      const token = String(body.token ?? '');
      if (!token) throw new AppError('缺少清理令牌', { code: 'bad_request' });
      const ran = await this.cleanups.runToken(token);
      return { cleaned: ran };
    }
    if (action === 'check') return this.checkAll(body);
    const [group, type] = action.split('/');
    const id = canonical(body.type);
    const d = id ? this.drivers[id] : undefined;
    if (!d) {
      throw new AppError(`该网盘驱动尚未移植：${body.type ?? '(空)'}`, { code: 'unsupported_drive' });
    }
    return this.shareCall(d, type, body);
  }

  /** @param {any} item */
  async checkOne(item) {
    const raw = item && typeof item === 'object' ? item : { url: String(item ?? '') };
    const url = String(raw.url ?? '');
    const id = canonical(raw.type);
    const d = id ? this.drivers[id] : undefined;
    const base = {
      type: String(raw.type ?? ''),
      url,
      normalized_url: url,
      cache_hit: false,
      checked_at: Math.floor(this.now() / 1000),
      expires_at: 0,
    };
    if (!d || !url || !d.shareId(url)) {
      return { ...base, state: 'unsupported', summary: d ? '不是该网盘的分享链接' : STATE_SUMMARY.unsupported };
    }
    try {
      const state = await d.check({ item: { url, password: String(raw.password ?? '') } });
      return { ...base, state, summary: STATE_SUMMARY[state] ?? STATE_SUMMARY.uncertain };
    } catch (e) {
      if (e instanceof CheckLimited) return { ...base, state: 'uncertain', summary: '检测过于频繁，稍后重试' };
      throw e;
    }
  }

  /** 批量检测：结果顺序与入参一一对应（fm.pan.check 契约）。 */
  async checkAll(body) {
    const items = Array.isArray(body.items) ? body.items : [];
    const results = new Array(items.length);
    let cursor = 0;
    const worker = async () => {
      for (;;) {
        const i = cursor++;
        if (i >= items.length) return;
        try {
          results[i] = await this.checkOne(items[i]);
        } catch {
          // 单条内部异常不拖垮整批
          results[i] = {
            type: String(items[i]?.type ?? ''),
            url: String(items[i]?.url ?? ''),
            normalized_url: String(items[i]?.url ?? ''),
            state: 'uncertain',
            cache_hit: false,
            checked_at: Math.floor(this.now() / 1000),
            expires_at: 0,
            summary: STATE_SUMMARY.uncertain,
          };
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CHECK_CONCURRENCY, items.length) }, worker));
    return { results };
  }
}

/**
 * 鉴权令牌：优先环境变量（server.json 可写死），否则随机生成。
 * 两种情况都写入 <数据目录>/token（0600），壳统一从该文件读取。
 * @returns {string}
 */
function resolveToken() {
  const dir = process.env.PAN_DRIVER_DATA || path.dirname(process.argv[1] || process.cwd());
  const file = path.join(dir, 'token');
  const token = process.env.PAN_DRIVER_TOKEN || randomBytes(24).toString('hex');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, `${token}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    /* Windows / sdcard 不支持权限位时忽略 */
  }
  return token;
}

async function main() {
  const server = new PanDriverServer();
  server.generatedToken = resolveToken();
  const port = await server.listen(parseInt(process.env.PORT ?? '0', 10) || 0);
  console.log(`[pan-driver] ${NAME} ${VERSION} listening on http://${HOST}:${port}`);
  try {
    await server.cleanups.sweepStale();
  } catch {
    /* 补清失败不影响服务 */
  }
  const shutdown = () => {
    server.close().finally(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

/** 启动服务；失败打印原因并以 1 退出。入口 main.js 无条件调用它。 */
function start() {
  return main().catch((e) => {
    console.error(`[pan-driver] 启动失败：${e?.message ?? e}`);
    process.exit(1);
  });
}

if (require.main === module) start();

module.exports = { PanDriverServer, resolveToken, start, NAME, VERSION };
