'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.PAN_DRIVER_TOKEN = 'test-token';
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pan-driver-'));
process.env.PAN_DRIVER_DATA = dataDir;

const { PanDriverServer, resolveToken } = require('../server');
const { installFake, ok, COOKIE, SHARE_URL, quarkPlaybackRoutes } = require('./helpers');

let server;
let base;

before(async () => {
  server = new PanDriverServer();
  const port = await server.listen(0);
  base = `http://127.0.0.1:${port}`;
});
after(async () => {
  await server.close();
  fs.rmSync(dataDir, { recursive: true, force: true });
});

/**
 * @param {string} route
 * @param {any} [body]
 * @param {{token?: string|null, raw?: string, method?: string}} [options]
 */
async function call(route, body = {}, { token = 'test-token', raw, method = 'POST' } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined || raw !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(base + route, {
    method,
    headers,
    body: raw !== undefined ? raw : method === 'GET' ? undefined : JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

test('健康检查免鉴权，其余接口必须带令牌', async () => {
  const health = await call('/health', undefined, { token: null, method: 'GET' });
  assert.equal(health.status, 200);
  assert.equal(health.body.data.name, 'dsplayer-pan-driver');
  const ids = health.body.data.drives.map((d) => d.id);
  assert.equal(ids.length, 17, '17 家驱动全部注册');
  assert.deepEqual(
    [...ids].sort(),
    ['115', '123', 'aliyun', 'baidu', 'c139', 'ctfile', 'feijipan', 'guangya', 'ilanzou', 'lanzou', 'pikpak', 'quark', 'tianyi', 'uc', 'weiyun', 'wopan', 'xunlei'].sort(),
  );
  assert.ok(health.body.data.drives.every((d) => /^\d+\.\d+\.\d+$/.test(d.version)), '每家带独立版本号');

  assert.equal((await call('/drives', undefined, { token: null, method: 'GET' })).status, 401);
  assert.equal((await call('/drives', undefined, { token: 'wrong', method: 'GET' })).status, 401);
  const drives = await call('/drives', undefined, { method: 'GET' });
  assert.equal(drives.status, 200);
  assert.equal(drives.body.data[0].webLogin.url, 'https://pan.quark.cn/?fr=pc&platform=pc');
  assert.equal(drives.body.data[0].loginModes.includes('qrcode'), true);
});

test('fm.pan.check：结果与入参一一对应，未移植 / 非本家链接回 unsupported', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('/share/sharepage/token')) return ok({ stoken: 'S' });
    if (url.includes('/share/sharepage/detail')) return ok({ list: [{ fid: 'f1' }] });
    return null;
  });
  try {
    const items = [];
    for (let i = 0; i < 4; i++) {
      items.push({ type: 'quark', url: SHARE_URL, password: '' });
      items.push({ type: 'nope', url: 'https://example.invalid/s/1abc', password: '' });
      items.push({ type: 'quark', url: 'https://example.com/x', password: '' });
    }
    const res = await call('/pan/check', { items });
    assert.equal(res.status, 200);
    assert.equal(res.body.data.results.length, 12);
    res.body.data.results.forEach((row, i) => {
      assert.equal(row.url, items[i].url);
      assert.equal(row.normalized_url, items[i].url);
      assert.equal(row.cache_hit, false);
      assert.equal(row.state, i % 3 === 0 ? 'ok' : 'unsupported');
    });
    assert.equal(res.body.data.results[1].summary, '暂不支持');
  } finally {
    fake.restore();
  }
});

test('网页登录：need_web（409）→ 带 Cookie 轮询 → done，flow 随即失效', async () => {
  const fake = installFake(quarkPlaybackRoutes());
  try {
    const start = await call('/drives/quark/login/start', { mode: 'web' });
    assert.equal(start.status, 409);
    assert.equal(start.body.ok, false);
    assert.equal(start.body.error.code, 'need_web');
    assert.equal(start.body.web.url, 'https://pan.quark.cn/?fr=pc&platform=pc');
    assert.deepEqual(start.body.web.readyWhen.names, ['__pus', '__puus']);
    const flowId = start.body.web.flowId;

    const bad = await call('/drives/quark/login/poll', { flowId, input: { webResult: { cookies: 'a=1' } } });
    assert.equal(bad.status, 400);
    assert.match(bad.body.error.message, /__pus 和 __puus/);

    const done = await call('/drives/quark/login/poll', { flowId, input: { webResult: { cookies: COOKIE } } });
    assert.equal(done.status, 200);
    assert.equal(done.body.data.kind, 'done');
    assert.equal(done.body.data.credentials.primary, COOKIE);
    assert.equal(done.body.data.account.name, '测试用户');

    const again = await call('/drives/quark/login/poll', { flowId, input: {} });
    assert.equal(again.status, 400);
    assert.equal(again.body.error.code, 'flow_expired');
  } finally {
    fake.restore();
  }
});

test('probe：带 auth，回 authPatch；登录失效回 401', async () => {
  let authorized = true;
  const fake = installFake((m, url) => {
    if (!url.includes('/member')) return null;
    return authorized ? ok({ nickname: 'N', use_capacity: '1', total_capacity: '2' }) : { status: 200, body: { status: 401, code: 31001 } };
  });
  try {
    const good = await call('/drives/quark/probe', { auth: { primary: COOKIE } });
    assert.equal(good.status, 200);
    assert.equal(good.body.data.ok, true);
    assert.equal(good.body.data.account.name, 'N');
    authorized = false;
    const expired = await call('/drives/quark/probe', { auth: { primary: COOKIE } });
    assert.equal(expired.status, 401);
    assert.equal(expired.body.error.code, 'login_required');
  } finally {
    fake.restore();
  }
});

test('分享：resolve（游客）→ file_url（账号，带回清理令牌）→ cleanup', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => (url.includes('/file/delete') ? ok({}) : undefined)),
  );
  try {
    const resolved = await call('/pan/share/resolve', { type: 'quark', url: SHARE_URL, password: '' });
    assert.equal(resolved.status, 200);
    const { share, files } = resolved.body.data;
    assert.equal(share.metadata.stoken, 'STOKEN');
    assert.equal(files[0].id, 'f1');

    const listed = await call('/pan/share/list', { type: 'quark', share, parent: 'rootfid' });
    assert.equal(listed.body.data.files.length, 1);

    const linked = await call('/pan/share/file_url', { type: 'quark', share, file: files[0], auth: { primary: COOKIE } });
    assert.equal(linked.status, 200);
    assert.equal(linked.body.data.url, 'https://dl.quark.cn/play/a.mp4');
    assert.equal(linked.body.data.headers.Cookie, COOKIE);
    assert.equal(typeof linked.body.data.cleanupToken, 'string');
    assert.equal(linked.body.data.authPatch.primary, undefined);

    const token = linked.body.data.cleanupToken;
    const cleaned = await call('/pan/cleanup', { token });
    assert.equal(cleaned.body.data.cleaned, true);
    assert.equal(fake.urls('/file/delete').length, 1);
    assert.equal((await call('/pan/cleanup', { token })).body.data.cleaned, false);
  } finally {
    fake.restore();
  }
});

test('未知网盘类型 / 未安装的驱动 / 非法请求体：明确报错', async () => {
  const unsupported = await call('/pan/share/resolve', { type: 'nope', url: 'https://example.invalid/s/1a' });
  assert.equal(unsupported.status, 400);
  assert.equal(unsupported.body.error.code, 'unsupported_drive');
  assert.equal((await call('/drives/nope/probe', {})).body.error.code, 'unknown_drive');
  assert.equal((await call('/pan/check', undefined, { raw: '{bad' })).status, 400);
  assert.equal((await call('/pan/check', undefined, { raw: '[1]' })).status, 400);
  assert.equal((await call('/nope', {})).status, 400);
  assert.equal((await call('/pan/check', {}, { method: 'GET' })).status, 400);
});

test('token 落在数据目录供壳读取；未配置环境变量时随机生成', () => {
  const env = process.env.PAN_DRIVER_TOKEN;
  try {
    assert.equal(resolveToken(), 'test-token');
    assert.equal(fs.readFileSync(path.join(dataDir, 'token'), 'utf8').trim(), 'test-token');
    delete process.env.PAN_DRIVER_TOKEN;
    const generated = resolveToken();
    assert.match(generated, /^[0-9a-f]{48}$/);
    assert.equal(fs.readFileSync(path.join(dataDir, 'token'), 'utf8').trim(), generated);
  } finally {
    process.env.PAN_DRIVER_TOKEN = env;
  }
});
