// 隔离冒烟：把打好的 zip 解到「源码不可达」的临时目录，用产物里的单文件启动服务，
// 逐个接口核对行为。不隔离会出假绿——在源码树里跑时缺的资源恰好能从源码树找到，
// 装到设备上就 404。
//
//   node scripts/smoke.mjs                    # 用 dist/ 里最新的 zip，不触网
//   node scripts/smoke.mjs path/to.zip --live # 追加一条真连夸克的分享检测
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const args = process.argv.slice(2);
const live = args.includes('--live');
const explicit = args.find((a) => a.endsWith('.zip'));
const dist = new URL('../dist/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const zip = explicit ?? (existsSync(dist) ? readdirSync(dist).find((f) => f.endsWith('.zip')) : undefined);
if (!zip) {
  console.error('[smoke] 找不到 zip，先跑 node scripts/build.mjs');
  process.exit(2);
}
const zipPath = explicit ?? join(dist, zip);

const sandbox = mkdtempSync(join(tmpdir(), 'pan-driver-smoke-'));
const dataDir = join(sandbox, 'data');
const port = 20000 + Math.floor(Math.random() * 20000);
let child;
let failed = 0;

/** @param {boolean} ok @param {string} label @param {string} [detail] */
function check(ok, label, detail = '') {
  console.log(`${ok ? '  PASS' : '  FAIL'}  ${label}${detail ? `  ${detail}` : ''}`);
  if (!ok) failed++;
}

try {
  execFileSync('python', ['-I', '-c', 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])', zipPath, sandbox], { stdio: 'inherit' });
  const manifest = JSON.parse(readFileSync(join(sandbox, 'server.json'), 'utf8'));
  const entry = join(sandbox, manifest.workDir, manifest.entry ?? 'index.js');
  check(existsSync(entry), 'zip 根部 server.json + 同名 workDir 目录层', manifest.workDir);

  child = spawn(process.execPath, [entry], {
    cwd: sandbox,
    env: { ...process.env, PORT: String(port), PAN_DRIVER_DATA: dataDir, PAN_DRIVER_TOKEN: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stdout.on('data', (d) => (log += d));
  child.stderr.on('data', (d) => (log += d));

  const base = `http://127.0.0.1:${port}`;
  let up = false;
  for (let i = 0; i < 40 && !up; i++) {
    try {
      const r = await fetch(`${base}/health`);
      up = r.ok;
    } catch {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  check(up, '产物启动并响应 /health', up ? '' : log.slice(-600));

  const health = await (await fetch(`${base}/health`)).json();
  check(health.ok && health.data.name === 'dsplayer-pan-driver', '健康检查免鉴权', `v${health.data.version}`);
  const ids = health.data.drives.map((d) => d.id);
  check(ids.length === 17, '17 家驱动全部注册', ids.join(','));

  check((await fetch(`${base}/drives`)).status === 401, '无令牌访问受保护接口回 401');
  const token = readFileSync(join(dataDir, 'token'), 'utf8').trim();
  const call = async (path, body, extraHeaders = {}) =>
    fetch(base + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...extraHeaders },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const drives = await (await call('/drives')).json();
  check(drives.ok && drives.data.every((d) => d.version && d.label && Array.isArray(d.loginModes)), '/drives 元信息完整');

  const web = await call('/drives/quark/login/start', { mode: 'web' });
  const webBody = await web.json();
  check(web.status === 409 && webBody.error.code === 'need_web' && webBody.web.flowId, '网页登录回 409 need_web', webBody.web?.url ?? '');

  const bad = await call('/pan/check', { items: [{ type: 'nope', url: 'https://example.com/x' }] });
  const badBody = await bad.json();
  check(bad.status === 200 && badBody.data.results[0].state === 'unsupported', '未知网盘类型判 unsupported');

  const unsupported = await call('/pan/share/resolve', { type: 'nope', url: 'https://example.com' });
  check(unsupported.status === 400 && (await unsupported.json()).error.code === 'unsupported_drive', '未移植网盘明确报错');

  const wrong = await fetch(`${base}/drives`, { headers: { Authorization: 'Bearer wrong' } });
  check(wrong.status === 401, '错误令牌回 401');

  if (live) {
    const res = await (
      await call('/pan/check', { items: [{ type: 'quark', url: 'https://pan.quark.cn/s/0123456789abcdef012345', password: '' }] })
    ).json();
    const row = res.data.results[0];
    check(row.state === 'bad', '真连夸克：编造的分享判已失效', `${row.state} / ${row.summary}`);
  }
} catch (e) {
  check(false, '冒烟过程异常', e?.message ?? String(e));
} finally {
  if (child) {
    child.kill();
    await new Promise((r) => child.once('exit', r));
  }
  rmSync(sandbox, { recursive: true, force: true });
}
console.log(failed ? `[smoke] ${failed} 项失败` : '[smoke] 全部通过');
process.exit(failed ? 1 : 0);
