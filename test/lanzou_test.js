'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { LanzouDriver } = require('../lib/drivers/lanzou');
const { lanzouChallengeCookie, LanzouPage } = require('../lib/drivers/lanzou_protocol');
const { LoginRequired } = require('../lib/core/errors');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const UA_STUB = 'UA-STUB';
/** UA 池替身：身份固定、rotate 最多 2 次（对应 DesktopBrowserUaSession 3 个身份上限）。 */
const stubPool = () => {
  let rotations = 0;
  return {
    next: () => ({ value: UA_STUB, model: 'chrome', version: '131' }),
    start: () => ({ current: { value: UA_STUB }, rotate: () => ++rotations < 3 }),
  };
};
const newDriver = () => ({
  driver: new LanzouDriver({
    now: () => FIXED,
    delay: async () => {},
    pool: stubPool(),
  }),
});

const SINGLE_PAGE = `<!DOCTYPE html>
<html><head><title>测试文件.mp4 - 蓝奏云</title></head>
<body>
<div class="n_filesize">文件大小：4.00 M</div>
<iframe src="/fn123" style="display:none"></iframe>
</body></html>`;

const FRAME_PAGE = `<html><body>
<script>
var sign = 'SIG1';
var ajaxdata = 'AJX';
data: {action: 'downprocess', sign: sign, signs: ajaxdata, websignkey: 'KEY1', websign: 'WS', kd: 1, ves: 1, url: '/ajaxm.php?file=1984'}
</script>
</body></html>`;

const MEMBER_PAGE = `<html><body>
<div class="n_box_3fn">文件A.mp4</div>
<script>
var sign = 'SIG2';
var ajaxdata = 'AJX2';
data: {action: 'downprocess', sign: sign, signs: ajaxdata, kd: 1, ves: 1, url: '/ajaxm.php?file=99'}
</script>
</body></html>`;

const FOLDER_PAGE = `<html><head><title>占位</title></head><body>
<script>
document.title = '我的分享文件夹';
var folder_lx = 2;
var folder_fid = 666666;
var folder_t = '1717171717';
var folder_k = 'kkk';
data: {lx: folder_lx, fid: folder_fid, t: folder_t, k: folder_k, pwd: ''}
url: '/filemoreajax.php?vyqtf=5'
</script>
<div class="mbxfolder"><a href="/bABC123"><span class="filename">子目录A</span></a></div>
</body></html>`;

const PASSWORD_PAGE = `<html><body>
<script>
function down_p(pwd) {}
var sign = 'SIGP';
data: {action: 'downprocess', sign: sign, kd: 1, url: '/ajaxm.php?file=7'}
</script>
<input type="password" id="pwd">
</body></html>`;

const UNAVAILABLE_PAGE = `<html><body><div>文件取消分享了</div></body></html>`;

const noDelay = { now: () => FIXED, delay: async () => {}, pool: stubPool() };

test('shareId：蓝奏域名族 + 末段路径（auth.dart:578-579、models.dart lanzouHostPattern）', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://pan.lanzou.com/s/abc123'), 'abc123');
  assert.equal(driver.shareId('https://www.lanzoui.com/iAbC'), 'iAbC');
  assert.equal(driver.shareId('https://developer.lanzouk.com/u/xx9'), 'xx9');
  assert.equal(driver.shareId('https://lanzoux.com/'), null);
  assert.equal(driver.shareId('https://lanzos.com/abc'), null);
  assert.equal(driver.shareId('https://evil.com/s/abc'), null);
});

test('plausible / normalize：Cookie 需含 ylogin + phpdisk_info（auth.dart:852-860）', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible('ylogin=1; phpdisk_info=a'), true);
  assert.equal(driver.plausible('ylogin=1'), false);
  assert.equal(driver.normalize(' Cookie: ylogin=1; phpdisk_info=a '), 'ylogin=1; phpdisk_info=a');
  assert.throws(() => driver.normalize('a=1'), /ylogin 和 phpdisk_info/);
});

test('acw_sc__v2：40 位 arg1 → 40 位十六进制 Cookie；非挑战页返回 null（lanzou_protocol.dart:381-439）', () => {
  const arg1 = '0123456789abcdef0123456789abcdef01234567';
  const cookie = lanzouChallengeCookie(`<script>var arg1='${arg1}';</script>`);
  assert.match(cookie, /^[0-9a-f]{40}$/);
  // 固定输入的输出必须稳定
  assert.equal(cookie, lanzouChallengeCookie(`var arg1="${arg1}"`));
  assert.equal(lanzouChallengeCookie('<html>no challenge</html>'), null);
});

test('单文件分享：主页 → iframe → ajaxm.php，请求体与直链（lanzou.dart:102-224）', async () => {
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://pan.lanzou.com/s/iAbC') {
      return { status: 200, body: SINGLE_PAGE, headers: { 'content-type': ['text/html'] } };
    }
    if (method === 'GET' && url === 'https://pan.lanzou.com/fn123') {
      assert.equal(options.headers.Referer, 'https://pan.lanzou.com/s/iAbC');
      assert.equal(options.headers['User-Agent'], UA_STUB, 'UA 池身份贯穿一次解析');
      return { status: 200, body: FRAME_PAGE, headers: { 'content-type': ['text/html'] } };
    }
    if (method === 'POST' && url === 'https://pan.lanzou.com/ajaxm.php?file=1984') {
      const body = new URLSearchParams(options.body);
      assert.equal(body.get('action'), 'downprocess');
      assert.equal(body.get('sign'), 'SIG1');
      assert.equal(body.get('signs'), 'AJX');
      assert.equal(body.get('websignkey'), 'KEY1');
      assert.equal(body.get('kd'), '1');
      assert.equal(options.headers.Origin, 'https://pan.lanzou.com');
      assert.equal(options.headers['X-Requested-With'], 'XMLHttpRequest');
      return { status: 200, body: JSON.stringify({ zt: 1, dom: 'https://vip.dps.lanzoupa.com', url: 'file123', inf: 0 }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://pan.lanzou.com/s/iAbC' });
    assert.equal(out.share.title, '测试文件.mp4');
    assert.equal(out.share.metadata.displaySize, String(4 * 1024 * 1024));
    assert.equal(out.files[0].id, 'iAbC');
    assert.equal(out.files[0].size, 4 * 1024 * 1024);
  } finally {
    fake.restore();
  }
});

test('单文件下载：down_ip 种 Cookie、跳转跟到内容长度（lanzou.dart:1109-1198）', async () => {
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://pan.lanzou.com/s/iAbC') return { status: 200, body: SINGLE_PAGE };
    if (method === 'GET' && url === 'https://pan.lanzou.com/fn123') return { status: 200, body: FRAME_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/ajaxm.php?file=1984') {
      return { status: 200, body: JSON.stringify({ zt: 1, dom: 'https://vip.dps.lanzoupa.com', url: 'file123', inf: 0 }) };
    }
    if (url.startsWith('https://vip.dps.lanzoupa.com/file/file123')) {
      assert.match(options.headers.Cookie ?? '', /down_ip=1/);
      return { status: 302, body: '', headers: { location: ['https://vip.dps.lanzoupa.com/file/real456'] } };
    }
    if (url.startsWith('https://vip.dps.lanzoupa.com/file/real456')) {
      return { status: 200, body: '', headers: { 'content-type': ['application/octet-stream'], 'content-length': ['4194304'] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://pan.lanzou.com/s/iAbC' });
    const spec = await driver.shareFileUrl({ share: out.share, file: out.files[0] });
    assert.equal(spec.url, 'https://vip.dps.lanzoupa.com/file/real456');
    assert.equal(spec.expectedSize, 4194304);
  } finally {
    fake.restore();
  }
});

test('需要提取码：缺码拒绝、带码 POST p 字段（lanzou.dart:279-310）', async () => {
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url.startsWith('https://pan.lanzou.com/s/p8')) return { status: 200, body: PASSWORD_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/ajaxm.php?file=7') {
      assert.equal(new URLSearchParams(options.body).get('p'), '8888');
      return { status: 200, body: JSON.stringify({ zt: 1, dom: 'https://dl.lanzoupa.com', url: 'x1', inf: '带码文件.zip' }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/s/p8' }), /需要提取码/);
    const out = await driver.shareResolve({ url: 'https://pan.lanzou.com/s/p8?pwd=8888', password: '' });
    assert.equal(out.files[0].name, '带码文件.zip');
  } finally {
    fake.restore();
  }
});

test('提取码错误 / 分享失效 / 限频文案（lanzou.dart:168-179）', async () => {
  let zt = 3;
  const fake = installFake((method, url) => {
    if (method === 'GET' && url.startsWith('https://pan.lanzou.com/s/p8')) return { status: 200, body: PASSWORD_PAGE };
    if (method === 'POST' && url.includes('ajaxm.php?file=7')) return { status: 200, body: JSON.stringify({ zt, inf: zt === 3 ? '密码错误' : zt === 0 ? '其他错误' : '稍后再试' }) };
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/s/p8?pwd=8888' }), /蓝奏提取码错误/);
    zt = 4;
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/s/p8?pwd=8888' }), /蓝奏请求过于频繁/);
    zt = 0;
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/s/p8?pwd=8888' }), /蓝奏解析失败/);
  } finally {
    fake.restore();
  }
});

test('已取消分享直接拒绝（lanzou.dart:109）', async () => {
  const fake = installFake((method, url) =>
    method === 'GET' && url === 'https://pan.lanzou.com/s/gone' ? { status: 200, body: UNAVAILABLE_PAGE } : null,
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/s/gone' }), /已取消分享或不存在/);
  } finally {
    fake.restore();
  }
});

test('文件夹分享：子目录锚点 + filemoreajax 翻页（zt 4 退避重试）（lanzou.dart:356-534）', async () => {
  let pages = 0;
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://pan.lanzou.com/fs/bRoot') return { status: 200, body: FOLDER_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/filemoreajax.php') {
      const body = new URLSearchParams(options.body);
      pages += 1;
      // zt 4 限频重试不推进 pg（lanzou.dart:437-444）
      const expectedPg = pages <= 3 ? '1' : '2';
      assert.deepEqual(
        { lx: body.get('lx'), fid: body.get('fid'), t: body.get('t'), k: body.get('k'), pwd: body.get('pwd'), pg: body.get('pg') },
        { lx: '2', fid: '666666', t: '1717171717', k: 'kkk', pwd: '', pg: expectedPg },
      );
      if (pages <= 2) return { status: 200, body: JSON.stringify({ zt: 4 }) };
      if (pages === 3) {
        return {
          status: 200,
          body: JSON.stringify({ zt: 1, text: [{ id: 'iABC?sign=x', name_all: '文件A.mp4', size: '1.5 M', time: '2024-01-01' }] }),
        };
      }
      return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://pan.lanzou.com/fs/bRoot' });
    assert.equal(out.share.rootId, 'https://pan.lanzou.com/fs/bRoot');
    assert.equal(out.share.title, '我的分享文件夹');
    assert.deepEqual(
      out.files.map((f) => [f.id, f.name, f.isDirectory, f.size, f.parentId]),
      [['https://pan.lanzou.com/bABC123', '子目录A', true, 0, out.share.rootId], ['iABC', '文件A.mp4', false, 1572864, out.share.rootId]],
    );
    assert.equal(out.files[1].token, 'https://pan.lanzou.com/iABC?sign=x');
    assert.equal(out.files[1].modifiedAt, '2024-01-01');
    // 再列一次走真实刷新
    const again = await driver.shareList({ share: out.share, parent: out.share.rootId });
    assert.equal(again.files.length, 2);
  } finally {
    fake.restore();
  }
});

test('文件夹列表：zt 3 判提取码错误', async () => {
  const fake = installFake((method, url) => {
    if (method === 'GET' && url === 'https://pan.lanzou.com/fs/bRoot') return { status: 200, body: FOLDER_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/filemoreajax.php') {
      return { status: 200, body: JSON.stringify({ zt: 3 }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/fs/bRoot' }), /蓝奏提取码错误/);
  } finally {
    fake.restore();
  }
});

test('文件夹内文件取链：member token → 单文件解析 → 直链（lanzou.dart:673-752）', async () => {
  let filemoreCalls = 0;
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://pan.lanzou.com/fs/bRoot') return { status: 200, body: FOLDER_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/filemoreajax.php') {
      filemoreCalls += 1;
      if (filemoreCalls === 1) {
        return {
          status: 200,
          body: JSON.stringify({ zt: 1, text: [{ id: 'iABC?sign=x', name_all: '文件A.mp4', size: '1.5 M', time: '2024-01-01' }] }),
        };
      }
      return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    if (method === 'GET' && url === 'https://pan.lanzou.com/iABC?sign=x') {
      assert.equal(options.headers.Referer, 'https://pan.lanzou.com/iABC?sign=x', '跳转 Referer 为分享页本身');
      return { status: 200, body: MEMBER_PAGE };
    }
    if (method === 'POST' && url === 'https://pan.lanzou.com/ajaxm.php?file=99') {
      assert.equal(new URLSearchParams(options.body).get('sign'), 'SIG2');
      return { status: 200, body: JSON.stringify({ zt: 1, dom: 'https://dl.lanzoupa.com', url: 'part9', inf: 0 }) };
    }
    if (url.startsWith('https://dl.lanzoupa.com/file/part9')) {
      return { status: 200, body: '', headers: { 'content-type': ['application/octet-stream'], 'content-length': ['1572864'] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://pan.lanzou.com/fs/bRoot' });
    const member = files.find((f) => f.id === 'iABC');
    const spec = await driver.shareFileUrl({ share, file: member });
    assert.equal(spec.url, 'https://dl.lanzoupa.com/file/part9');
    assert.equal(spec.fileName, '文件A.mp4');
    assert.equal(spec.expectedSize, 1572864);
    assert.equal(filemoreCalls, 2, '取链复用 complete 缓存：首页 + 终止页各一次');
  } finally {
    fake.restore();
  }
});

test('单文件大小校验：列表尺寸与页面展示不一致时拒绝（lanzou.dart:727-732）', async () => {
  const fake = installFake((method, url) => {
    if (method === 'GET' && url === 'https://pan.lanzou.com/s/iAbC') return { status: 200, body: SINGLE_PAGE };
    if (method === 'GET' && url === 'https://pan.lanzou.com/fn123') return { status: 200, body: FRAME_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/ajaxm.php?file=1984') {
      return { status: 200, body: JSON.stringify({ zt: 1, dom: 'https://vip.dps.lanzoupa.com', url: 'file123', inf: 0 }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://pan.lanzou.com/s/iAbC' });
    await assert.rejects(
      driver.shareFileUrl({ share, file: { id: 'iAbC', isDirectory: false, size: 123 } }),
      /蓝奏源文件已变化/,
    );
  } finally {
    fake.restore();
  }
});

test('403 被拦截：UA 池轮换 3 次后放弃（desktop_browser_ua.dart:100-115）', async () => {
  const fake = installFake((method, url) =>
    method === 'GET' && url === 'https://pan.lanzou.com/s/iAbC' ? { status: 403, body: '' } : null,
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://pan.lanzou.com/s/iAbC' }), /蓝奏分享页面被拦截/);
    assert.equal(fake.urls('https://pan.lanzou.com/s/iAbC').length, 3);
  } finally {
    fake.restore();
  }
});

test('账号密码登录：登录页 → uselogin → 跳转 → Cookie（lanzou_login.dart:25-86）', async () => {
  let entryGets = 0;
  let diskGets = 0;
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://accounts.woozooo.com/accounts.php?action=login&ref=pc.woozooo.com') {
      entryGets += 1;
      if (entryGets === 1) {
        return { status: 200, body: `<script>var arg1='${'0123456789abcdef0123456789abcdef01234567'}';</script>` };
      }
      return { status: 200, body: '<html></html>', headers: { 'set-cookie': ['ASPSESSIONID=s1; Path=/'] } };
    }
    if (method === 'POST' && url === 'https://accounts.woozooo.com/accounts.php') {
      const body = new URLSearchParams(options.body);
      assert.deepEqual(
        { task: body.get('task'), username: body.get('username'), password: body.get('password'), ref: body.get('ref') },
        { task: 'uselogin', username: 'user@example.com', password: 'secret1', ref: 'pc.woozooo.com' },
      );
      return { status: 200, body: JSON.stringify({ zt: 1, msgs: 'https://pc.woozooo.com/mydisk.php?item=files&action=index' }) };
    }
    if (method === 'GET' && url.startsWith('https://pc.woozooo.com/mydisk.php')) {
      diskGets += 1;
      return {
        status: 200,
        body: "<script>var api = '/doupload.php?uid=123456&vei=x'; var vei = 'abcdX_-1';</script>",
        headers: { 'set-cookie': ['ylogin=1; Path=/; Domain=.woozooo.com', 'phpdisk_info=SECRET; Path=/; Domain=.woozooo.com'] },
      };
    }
    if (method === 'POST' && url.startsWith('https://pc.woozooo.com/doupload.php')) {
      const body = new URLSearchParams(options.body);
      assert.equal(body.get('task'), '5');
      assert.equal(body.get('folder_id'), '-1');
      return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const done = await driver.loginStart({ mode: 'password', input: { username: ' user@example.com ', password: 'secret1' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'passwordCookie');
    assert.equal(done.credentials.username, 'user@example.com');
    assert.match(done.credentials.primary, /ylogin=1/);
    assert.match(done.credentials.primary, /phpdisk_info=SECRET/);
    assert.equal(done.credentials.userId, '123456');
    assert.equal(done.account.name, '蓝奏云用户');
    assert.ok(diskGets >= 2, '登录跳转与账号校验各取一次盘面');
    assert.ok(entryGets >= 2, '挑战页重取一次');
  } finally {
    fake.restore();
  }
});

test('账号密码登录失败：密码错 / 需要网页验证 / 账号格式', async () => {
  const { driver } = newDriver();
  await assert.rejects(
    driver.loginStart({ mode: 'password', input: { username: '', password: 'secret1' }, data: {} }),
    /请输入蓝奏云账号/,
  );
  await assert.rejects(
    driver.loginStart({ mode: 'password', input: { username: 'u', password: '123' }, data: {} }),
    /至少 6 位/,
  );
  const fake = installFake((method, url) => {
    if (method === 'GET') return { status: 200, body: '<html></html>' };
    if (method === 'POST' && url === 'https://accounts.woozooo.com/accounts.php') {
      return { status: 200, body: JSON.stringify({ zt: 0, msgs: '密码不正确' }) };
    }
    return null;
  });
  try {
    const data = {};
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'secret1' }, data }),
      /蓝奏账号或密码错误/,
    );
  } finally {
    fake.restore();
  }
});

test('网页登录：采集 Cookie → 鉴权 → done', async () => {
  let disks = 0;
  const fake = installFake((method, url) => {
    if (method === 'GET' && url === 'https://pc.woozooo.com/mydisk.php?item=files&action=index') {
      disks += 1;
      return {
        status: 200,
        body: "<script>var api = '/doupload.php?uid=99&vei=v'; var vei = 'abcdX_-1';</script>",
        headers: { 'set-cookie': ['ylogin=7; Path=/', 'phpdisk_info=W; Path=/'] },
      };
    }
    if (method === 'POST' && url.startsWith('https://pc.woozooo.com/doupload.php')) {
      return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://pc.woozooo.com/account.php?action=login');
    assert.deepEqual(step.web.readyWhen, { type: 'cookie_has', names: ['ylogin', 'phpdisk_info'] });
    const again = await driver.loginPoll({ input: { webResult: { cookies: 'other=1' } }, data });
    assert.equal(again.kind, 'web', 'Cookie 不合格时回 web 步骤重采');
    const done = await driver.loginPoll({ input: { webResult: { cookies: 'ylogin=7; phpdisk_info=W' } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.userId, '99');
    assert.ok(disks >= 1, '网页 Cookie 经账号通道校验');
  } finally {
    fake.restore();
  }
});

test('直填 Cookie 登录', async () => {
  const fake = installFake((method, url) => {
    if (method === 'GET' && url === 'https://pc.woozooo.com/mydisk.php?item=files&action=index') {
      return { status: 200, body: "<script>var api = '/doupload.php?uid=5&vei=v'; var vei = 'abcdX_-1';</script>" };
    }
    if (method === 'POST' && url.startsWith('https://pc.woozooo.com/doupload.php')) {
      return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'cookie', input: { raw: 'ylogin=1; phpdisk_info=x' }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, 'ylogin=1; phpdisk_info=x');
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：task 47 子目录 + task 5 文件分页（lanzou_upload.dart:191-227）', async () => {
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://pc.woozooo.com/mydisk.php?item=files&action=index') {
      return { status: 200, body: "<script>var api = '/doupload.php?uid=5&vei=v'; var vei = 'abcdX_-1';</script>" };
    }
    if (method === 'POST' && url.startsWith('https://pc.woozooo.com/doupload.php')) {
      const body = new URLSearchParams(options.body);
      if (body.get('task') === '47') {
        assert.equal(body.get('folder_id'), '-1');
        return { status: 200, body: JSON.stringify({ zt: 1, text: [{ fol_id: '111', name: '目录A' }] }) };
      }
      if (body.get('task') === '5') {
        if (body.get('pg') === '1') {
          return {
            status: 200,
            body: JSON.stringify({ zt: 1, text: [{ id: '222', name_all: '文件B.txt', size: '2 KB', time: '2024-05-01' }] }),
          };
        }
        return { status: 200, body: JSON.stringify({ zt: 1, text: [] }) };
      }
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: '-1', auth: { primary: 'ylogin=1; phpdisk_info=x' } });
    assert.deepEqual(
      out.files.map((f) => [f.id, f.name, f.isDirectory, f.size]),
      [
        ['d:111', '目录A', true, 0],
        ['f:222', '文件B.txt', false, 2048],
      ],
    );
    assert.equal(out.files[1].modifiedAt, '2024-05-01');
    assert.match(out.authPatch.primary ?? '', /ylogin=1/);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：task 22 分享链接 → 解析 → 直链（lanzou.dart:678-692）', async () => {
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url === 'https://pc.woozooo.com/mydisk.php?item=files&action=index') {
      return { status: 200, body: "<script>var api = '/doupload.php?uid=5&vei=v'; var vei = 'abcdX_-1';</script>" };
    }
    if (method === 'POST' && url.startsWith('https://pc.woozooo.com/doupload.php')) {
      const body = new URLSearchParams(options.body);
      if (body.get('task') === '22') {
        assert.equal(body.get('file_id'), '222');
        return {
          status: 200,
          body: JSON.stringify({ zt: 1, info: { f_id: 'zz9', is_newd: 'pan.lanzou.com', pwd: 'a1b2' } }),
        };
      }
      if (body.get('task') === '5') return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    if (method === 'GET' && url === 'https://pan.lanzou.com/zz9') return { status: 200, body: MEMBER_PAGE };
    if (method === 'POST' && url === 'https://pan.lanzou.com/ajaxm.php?file=99') {
      // 无密码分享走 signs/websignkey 分支，提取码只进元数据
      assert.equal(new URLSearchParams(options.body).get('signs'), 'AJX2');
      return { status: 200, body: JSON.stringify({ zt: 1, dom: 'https://dl.lanzoupa.com', url: 'p1', inf: 0 }) };
    }
    if (url.startsWith('https://dl.lanzoupa.com/file/p1')) {
      return { status: 200, body: '', headers: { 'content-type': ['application/octet-stream'], 'content-length': ['10'] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({ file: { id: 'f:222', name: '文件B.txt', isDirectory: false }, auth: { primary: 'ylogin=1; phpdisk_info=x' } });
    assert.equal(out.url, 'https://dl.lanzoupa.com/file/p1');
    assert.equal(out.fileName, '文件B.txt', '个人文件名覆盖分享名');
  } finally {
    fake.restore();
  }
});

test('个人盘未登录：列目录 / 取链都要求登录', async () => {
  const { driver } = newDriver();
  await assert.rejects(driver.personalList({ parent: '-1', auth: null }), LoginRequired);
  await assert.rejects(driver.personalFileUrl({ file: { id: 'f:1', isDirectory: false }, auth: null }), LoginRequired);
});

test('probe 走账号校验；check 恒为 unsupported', async () => {
  const fake = installFake((method, url) => {
    if (method === 'GET' && url === 'https://pc.woozooo.com/mydisk.php?item=files&action=index') {
      return { status: 200, body: "<script>var api = '/doupload.php?uid=5&vei=v'; var vei = 'abcdX_-1';</script>" };
    }
    if (method === 'POST' && url.startsWith('https://pc.woozooo.com/doupload.php')) {
      return { status: 200, body: JSON.stringify({ zt: 2, text: [] }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { primary: 'ylogin=1; phpdisk_info=x' } });
    assert.equal(out.ok, true);
    assert.equal(out.account.name, '蓝奏云用户');
    assert.equal(await driver.check({ item: { url: 'https://pan.lanzou.com/s/abc' } }), 'unsupported');
  } finally {
    fake.restore();
  }
});

test('LanzouPage：文件夹页终止标记 folderPageSize（lanzou_protocol.dart:80-93）', () => {
  const page = new LanzouPage(`<script>
var rows = xmlhttp.text;
if (rows.length < 50) { document.getElementById('filemore').style.display='none'; }
</script>`);
  assert.equal(page.folderPageSize, 50);
  const plain = new LanzouPage('<script>var x = 1;</script>');
  assert.equal(plain.folderPageSize, null);
});
