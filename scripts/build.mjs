// 构建并打出 DsPlayer 市场服务包。照 node-service-bundler 技能的「全内联」形态：
// esbuild 把 server.js 及全部依赖（含 @noble/secp256k1）打成单文件，零 node_modules。
//
//   node scripts/build.mjs            → dist/stage/ 铺好的包内容 + dist/pan-driver-<版本>.zip
//
// zip 结构（硬约定）：根部 server.json + 与 workDir 同名的目录层 pan-driver/。
// 安装器整包解到 sdcard/dsplayer/server/node/pan-driver/，由 nodejs 运行时拉起。
import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const readText = (file) => readFileSync(file, 'utf8');
const pkg = JSON.parse(readText(join(root, 'package.json')));
const manifest = JSON.parse(readText(join(root, 'server.json')));

const dist = join(root, 'dist');
const stage = join(dist, 'stage');
const workDir = manifest.workDir;
rmSync(dist, { recursive: true, force: true });
mkdirSync(join(stage, workDir), { recursive: true });

// 1. 单文件 bundle（CJS；入口 main.js 无条件启动——不能靠 require.main 判定，
//    见 main.js 头注）
await build({
  entryPoints: [join(root, 'main.js')],
  outfile: join(stage, workDir, manifest.entry ?? 'index.js'),
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'cjs',
  legalComments: 'none',
  logLevel: 'warning',
});

// 2. 版本元信息：市场读已装版本用（服务包缺它会「显示已安装但版本未知」）
const version = pkg.version;
writeFileSync(
  join(stage, workDir, 'package.json'),
  `${JSON.stringify({ name: pkg.name, version, main: manifest.entry ?? 'index.js', license: pkg.license }, null, 2)}\n`,
);

// 3. 许可证与来源声明随包（AGPL 上游要求）
copyFileSync(join(root, 'LICENSE'), join(stage, workDir, 'LICENSE'));
copyFileSync(join(root, 'NOTICE.md'), join(stage, workDir, 'SOURCE-NOTICE.txt'));

// 4. 根部清单：版本号以 package.json 为唯一来源
writeFileSync(join(stage, 'server.json'), `${JSON.stringify({ ...manifest, version }, null, 2)}\n`);

// 5. Python zipfile + 固定时间戳 → md5 可复现（禁用 7-Zip）
const zip = join(dist, `${pkg.name}-${version}.zip`);
execFileSync('python', ['-I', join(root, 'scripts', 'pack.py'), stage, zip, workDir], { stdio: 'inherit' });

const bytes = readFileSync(zip);
console.log(`[build] ${zip} (${(bytes.length / 1024).toFixed(1)} KB, md5 ${md5(bytes)})`);
console.log('[build] 下一步：把 zip 复制到源码不可达的隔离目录冒烟（见 scripts/smoke.mjs）');

function md5(buf) {
  return execFileSync('node', ['-e', "process.stdout.write(require('node:crypto').createHash('md5').update(require('node:fs').readFileSync(0)).digest('hex'))"], { input: buf }).toString();
}
