'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { CtfileDriver } = require('../lib/drivers/ctfile');
const { CtfileCaptchaChallenge } = require('../lib/drivers/ctfile_captcha');
const { LoginRequired, NeedWeb } = require('../lib/core/errors');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const UA_STUB = 'UA-STUB';
const BARE = 'ctSessToken_abcdefghijklmnop';
const WEB_COOKIE = 'ctfile_session=W1; other=x';
const V1_AUTH = { primary: BARE };

const newDriver = (overrides = {}) => {
  const waits = [];
  const driver = new CtfileDriver({
    now: () => FIXED,
    delay: async (ms) => waits.push(ms),
    pool: { next: () => ({ value: UA_STUB, model: 'chrome', version: '153' }) },
    ...overrides,
  });
  return { driver, waits };
};

const okCode = (payload) => ({ status: 200, body: JSON.stringify({ code: 200, ...payload }) });

/** v1 账号校验 + 网页通道完整路由。 */
function legacyAccountRoutes(method, url) {
  if (url === 'https://rest.ctfile.com/v1/user/info/profile') return okCode({ userid: 'u55', nick_name: 'V1用户' });
  if (url === 'https://rest.ctfile.com/v1/user/info/quota') return okCode({ space_used: 3, max_storage: 9 });
  return null;
}

function webRoutes() {
  let workspacePages = 0;
  return (method, url) => {
    if (url === 'https://api.ctfile.com/v4/user/auth/exchange-token') return okCode({ token: 'V4TOKEN', userid: 'u77', expires_in: 900 });
    if (url === 'https://api.ctfile.com/v4/user/profile/info') return okCode({ userid: 'u77', nick_name: '城通用户N' });
    if (url === 'https://api.ctfile.com/v4/workspace/manage/list') {
      workspacePages += 1;
      if (workspacePages % 2 === 1) {
        return okCode({
          workspaces: [{ id: '1', name: '私有', owner_id: 'u77', is_default: 1, is_private: 1, space_used: 5, space_quota: 10 }],
          has_more: true,
          next_start: 1,
        });
      }
      return okCode({ workspaces: [], has_more: false });
    }
    return null;
  };
}

test('plausible / normalize：裸 Session Token 或 ctfile_session Cookie（auth.dart:365-370）', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible(BARE), true);
  assert.equal(driver.plausible(WEB_COOKIE), true);
  assert.equal(driver.plausible('short'), false);
  assert.equal(driver.plausible('a=1;\u0001'), false);
  assert.equal(driver.normalize(` Cookie: ${WEB_COOKIE} `), WEB_COOKIE);
  assert.throws(() => driver.normalize('nope'), /Session Token/);
});

test('shareId：f/d/s 路由与城通域名族（auth.dart:399-406）', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://www.400gb.com/f/123456'), 'f/123456');
  assert.equal(driver.shareId('https://ctfile.com/d/2-abc'), 'd/2-abc');
  assert.equal(driver.shareId('https://pipipan.com/s/9x8y'), 's/9x8y');
  assert.equal(driver.shareId('https://ctfile.com/file/1_abc'), 'file/1_abc');
  assert.equal(driver.shareId('https://ctfile.com/help/faq'), null);
  assert.equal(driver.shareId('https://evil.com/f/123'), null);
});

test('直填 Session Token 登录：v1 校验回填 userId', async () => {
  const fake = installFake(legacyAccountRoutes);
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'token', input: { raw: BARE }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.userId, 'u55');
    assert.equal(done.account.name, 'V1用户');
    assert.equal(done.account.used, 3);
    assert.equal(done.account.total, 9);
  } finally {
    fake.restore();
  }
});

test('直填 ctfile_session Cookie：v4 换令牌校验（ctfile_web.dart:51-72）', async () => {
  const routes = webRoutes();
  const fake = installFake((method, url, options) => {
    const hit = routes(method, url);
    if (hit) return hit;
    if (url === 'https://api.ctfile.com/v4/file/browse/list') {
      assert.match(options.headers.Authorization, /^Bearer V4TOKEN$/);
      assert.match(options.headers.Cookie ?? '', /ctfile_session=W1/);
      return okCode({ results: [], totalNum: 0 });
    }
    return null;
  });
  try {
    const routes = webRoutes();
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'token', input: { raw: WEB_COOKIE }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'webCookie');
    assert.equal(done.account.name, '城通用户N');
    assert.equal(done.account.used, 5);
    assert.equal(done.account.total, 10);
  } finally {
    fake.restore();
  }
});

test('密码登录：预检 image → 直接提交成功（ctfile.dart:116-193）', async () => {
  const fake = installFake((method, url, options) => {
    if (url === 'https://rest.ctfile.com/p8/public/captcha/type?lang=zh-hans') {
      return okCode({ captcha_type: 'image', always_required: false });
    }
    if (url === 'https://rest.ctfile.com/p8/public/login/login?lang=zh-hans') {
      const body = JSON.parse(options.body);
      assert.deepEqual(body, { email: 'u@x.com', password: 'pwd12345', ref: '/', country: 'CN' });
      return okCode({ token: BARE });
    }
    return legacyAccountRoutes(method, url);
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const done = await driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'pwd12345' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, BARE);
    const call = fake.urls('/p8/public/login/login')[0];
    assert.equal(call.options.headers['User-Agent'], UA_STUB, '普通 UA 换池身份');
    assert.equal(call.options.headers['Accept-Language'], 'zh-CN');
  } finally {
    fake.restore();
  }
});

test('密码登录：always_required → 图片验证码 step → 验证码错重试 → 成功（captcha step）', async () => {
  let loginCalls = 0;
  let typeCalls = 0;
  const fake = installFake((method, url, options) => {
    if (url === 'https://rest.ctfile.com/p8/public/captcha/type?lang=zh-hans') {
      typeCalls += 1;
      return okCode({ captcha_type: 'image', always_required: true });
    }
    if (url === 'https://rest.ctfile.com/p8/public/captcha/get?act=login') {
      return { status: 200, body: 'not-fetched-by-driver', headers: { 'content-type': ['image/png'] } };
    }
    if (url === 'https://rest.ctfile.com/p8/public/login/login?lang=zh-hans') {
      loginCalls += 1;
      const body = JSON.parse(options.body);
      if (loginCalls === 1) {
        // always_required 预检后首轮提交就带验证码；错误响应不带 code 200
        assert.equal(body.captcha, 'Ab3xZ');
        return { status: 200, body: JSON.stringify({ code: 405, error_code: 'LOGIN_CAPTCHA_WRONG', captcha_type: 'image' }) };
      }
      assert.equal(body.captcha, 'Ab3xZ', '用户输入进入 captcha 字段');
      assert.match(body.captcha_id ?? '', /^[a-f0-9]{32}$/);
      return okCode({ token: BARE });
    }
    return legacyAccountRoutes(method, url);
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'pwd12345' }, data });
    assert.equal(step.kind, 'captcha');
    assert.match(step.image, /^https:\/\/rest\.ctfile\.com\/p8\/public\/captcha\/get\?act=login&id=[a-f0-9]{32}&lang=zh-hans$/);
    assert.equal(typeCalls, 1);
    const again = await driver.loginPoll({ input: { captcha: 'Ab3xZ' }, data });
    assert.equal(again.kind, 'captcha', '验证码错后重出验证码步骤');
    const done = await driver.loginPoll({ input: { captcha: 'Ab3xZ' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(loginCalls, 2);
  } finally {
    fake.restore();
  }
});

test('密码登录失败分支：密码错 / 需要扫码', async () => {
  let code = 'LOGIN_PASSWORD_WRONG';
  const fake = installFake((method, url) => {
    if (url === 'https://rest.ctfile.com/p8/public/captcha/type?lang=zh-hans') return okCode({ captcha_type: 'image' });
    if (url === 'https://rest.ctfile.com/p8/public/login/login?lang=zh-hans') {
      return { status: 200, body: JSON.stringify({ code: 405, error_code: code }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'bad' }, data }),
      /城通邮箱或密码错误/,
    );
    code = 'LOGIN_REQUIRE_QRSCAN';
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'bad' }, data }),
      /官方客户端扫码/,
    );
  } finally {
    fake.restore();
  }
});

test('密码登录：turnstile 托管验证 → web step → proof 消息（ctfile_captcha.dart）', async () => {
  const fake = installFake((method, url, options) => {
    if (url === 'https://rest.ctfile.com/p8/public/captcha/type?lang=zh-hans') {
      return okCode({ captcha_type: 'turnstile', always_required: true });
    }
    if (url === 'https://rest.ctfile.com/p8/public/login/login?lang=zh-hans') {
      const body = JSON.parse(options.body);
      assert.equal(body.turnstile_token, 'TOK1234567890ABCDEF');
      return okCode({ token: BARE });
    }
    return legacyAccountRoutes(method, url);
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'pwd12345' }, data });
    assert.equal(step.kind, 'web');
    assert.match(step.web.url, /^https:\/\/h5\.ctfile\.com\/captcha\/turnstile\.html\?source=p8&action=login&lang=zh-hans&theme=light&api=https%3A%2F%2Frest.ctfile.com$/);
    assert.match(step.web.script, /ctfile-turnstile/);
    await assert.rejects(
      driver.loginPoll({ input: { webResult: { value: JSON.stringify({ source: 'ctfile-turnstile', type: 'turnstile', event: 'error' }) } }, data }),
      /城通安全验证未完成/,
    );
    const done = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ source: 'ctfile-turnstile', type: 'turnstile', event: 'success', token: 'TOK1234567890ABCDEF' }) } },
      data,
    });
    assert.equal(done.kind, 'done');
  } finally {
    fake.restore();
  }
});

test('网页登录：ctfile_session Cookie → v4 账号校验 → done', async () => {
  const routes = webRoutes();
  const fake = installFake((method, url, options) => {
    const hit = routes(method, url);
    if (hit) return hit;
    if (url === 'https://api.ctfile.com/v4/file/browse/list') return okCode({ results: [], totalNum: 0 });
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.deepEqual(step.web.readyWhen, { type: 'cookie_has', names: ['ctfile_session'] });
    const again = await driver.loginPoll({ input: { webResult: { cookies: 'other=1' } }, data });
    assert.equal(again.kind, 'web');
    const done = await driver.loginPoll({ input: { webResult: { cookies: WEB_COOKIE } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.userId, 'u77');
  } finally {
    fake.restore();
  }
});

test('probe：v1 与 v4 两条通道', async () => {
  const fake = installFake(legacyAccountRoutes);
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: V1_AUTH });
    assert.equal(out.ok, true);
    assert.equal(out.account.name, 'V1用户');
    assert.equal(out.authPatch.userId, 'u55');
  } finally {
    fake.restore();
  }
  const routes = webRoutes();
  const fake2 = installFake((m, u, o) => routes(m, u) ?? (u === 'https://api.ctfile.com/v4/file/browse/list' ? okCode({ results: [], totalNum: 0 }) : null));
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { primary: WEB_COOKIE } });
    assert.equal(out.account.name, '城通用户N');
    assert.equal(out.authPatch.authType, 'webCookie');
    assert.equal(out.authPatch.userId, 'u77');
  } finally {
    fake2.restore();
  }
});

test('个人盘列目录：v4 browse list / v1 public list', async () => {
  const routes = webRoutes();
  const fake = installFake((method, url, options) => {
    const hit = routes(method, url);
    if (hit) return hit;
    if (url === 'https://api.ctfile.com/v4/file/browse/list') {
      const body = JSON.parse(options.body);
      assert.deepEqual(body, { workspace_id: '1', folder_id: 'd0', start: 0, pagesize: 100, orderby: 'old' });
      return okCode({
        results: [
          { fid: 'd3', name: 'docs', date: '2024-01-01', imgsrc: 'i.png' },
          { key: 'f9', name: 'a.zip', size: 7, date: '2024-01-02' },
        ],
        totalNum: 2,
      });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: 'd0', auth: { primary: WEB_COOKIE, userId: 'u77' } });
    assert.deepEqual(
      out.files.map((f) => [f.id, f.name, f.isDirectory, f.size]),
      [
        ['d3', 'docs', true, 0],
        ['f9', 'a.zip', false, 7],
      ],
    );
    assert.equal(out.files[1].thumbnailUrl, '');
    assert.equal(out.files[0].modifiedAt, '2024-01-01');
  } finally {
    fake.restore();
  }
  let legacyListCalls = 0;
  const fake2 = installFake((method, url, options) => {
    if (url === 'https://rest.ctfile.com/v1/public/file/list') {
      legacyListCalls += 1;
      assert.deepEqual(JSON.parse(options.body), {
        session: BARE,
        folder_id: 'd0',
        start: (legacyListCalls - 1) * 1,
        filter: 'all',
        orderby: 'old',
      });
      return legacyListCalls === 1
        ? okCode({ results: [{ key: 'f5', name: 'x.mp4', size: 8, date: 'd' }] })
        : okCode({ results: [] });
    }
    return legacyAccountRoutes(method, url);
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: 'd0', auth: V1_AUTH });
    assert.deepEqual(out.files.map((f) => [f.id, f.isDirectory]), [['f5', false]]);
  } finally {
    fake2.restore();
  }
});

test('个人盘取链：v4 fetch-url 与 v1 fetch_url', async () => {
  const routes = webRoutes();
  const fake = installFake((method, url, options) => {
    const hit = routes(method, url);
    if (hit) return hit;
    if (url === 'https://api.ctfile.com/v4/file/browse/fetch-url') {
      assert.match(JSON.parse(options.body).file_id, /^f9$/);
      return okCode({ download_url: 'https://down.ctfile.com/v4file' });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({ file: { id: 'f9', name: 'a.zip', size: 7, isDirectory: false }, auth: { primary: WEB_COOKIE, userId: 'u77' } });
    assert.equal(out.url, 'https://down.ctfile.com/v4file');
    assert.equal(out.expectedSize, 7);
    assert.equal(out.guestDownload, false);
    assert.equal(out.headers.Referer, 'https://www.ctfile.com/');
  } finally {
    fake.restore();
  }
  const fake2 = installFake((method, url, options) => {
    if (url === 'https://rest.ctfile.com/v1/public/file/fetch_url') {
      assert.deepEqual(JSON.parse(options.body), { session: BARE, file_id: '5' });
      return okCode({ download_url: 'https://down.ctfile.com/v1file' });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({ file: { id: 'f5', name: 'x.mp4', size: 8, isDirectory: false }, auth: V1_AUTH });
    assert.equal(out.url, 'https://down.ctfile.com/v1file');
  } finally {
    fake2.restore();
  }
});

test('分享解析（单文件）：getfile.php 参数与文件映射（ctfile.dart:395-427、447-462）', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith('https://webapi.ctfile.com/getfile.php?')) {
      const q = new URL(url).searchParams;
      assert.equal(q.get('path'), 'f');
      assert.equal(q.get('f'), '123456');
      assert.equal(q.get('passcode'), 'ab12');
      assert.equal(q.get('url'), 'https://www.400gb.com/f/123456?passcode=ab12');
      return okCode({
        file: { file_id: '123456', file_name: 'a.zip', file_size: 100, file_time: '2024-03-04', file_chk: 'CHK1', userid: '999', start_time: 1700000000, wait_seconds: 0 },
      });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://www.400gb.com/f/123456?passcode=ab12' });
    assert.equal(out.share.title, 'a.zip');
    assert.equal(out.share.rootId, 'd0');
    assert.equal(out.share.metadata.single, 'true');
    assert.deepEqual(out.files[0], {
      id: 'f123456',
      name: 'a.zip',
      displayName: null,
      isDirectory: false,
      size: 100,
      parentId: 'd0',
      token: 'https://www.400gb.com/f/123456?passcode=ab12',
      modifiedAt: '2024-03-04',
      thumbnailUrl: '',
      hashType: null,
      hashValue: null,
    });
  } finally {
    fake.restore();
  }
});

test('分享解析（目录）+ 列目录：aaData HTML 行解析（ctfile.dart:502-618）', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith('https://webapi.ctfile.com/getdir.php?') && url.includes('iDisplayStart') === false) {
      const q = new URL(url).searchParams;
      assert.equal(q.get('path'), 'd');
      assert.equal(q.get('d'), '2-abc');
      assert.equal(q.get('passcode'), '');
      return okCode({
        file: {
          folder_id: '2',
          folder_name: '目录X',
          url: 'https://webapi.ctfile.com/getdir.php?d=2&fk=abc',
        },
      });
    }
    if (url.startsWith('https://webapi.ctfile.com/getdir.php?') && url.includes('iDisplayStart')) {
      const q = new URL(url).searchParams;
      assert.equal(q.get('folder_id'), '2');
      assert.equal(q.get('iDisplayStart'), '0');
      assert.equal(q.get('iDisplayLength'), '100');
      assert.equal(q.get('sEcho'), '1');
      return okCode({
        aaData: [
          ['<a href="https://www.400gb.com/f/987654" title="文件Z.zip">文件Z.zip</a><input type="hidden" value="f987654">', ''],
          ['<a onclick="load_subdir( 555 ,\'aa11bb22\' );">子目录</a>', ''],
        ],
        iTotalDisplayRecords: 2,
      });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://ctfile.com/d/2-abc' });
    assert.equal(out.share.title, '目录X');
    assert.equal(out.share.rootId, 'd2');
    assert.deepEqual(
      out.files.map((f) => [f.id, f.name, f.isDirectory, f.parentId]),
      [
        ['f987654', '文件Z.zip', false, 'd2'],
        ['d555', '子目录', true, 'd2'],
      ],
    );
    assert.equal(out.files[0].token, 'https://www.400gb.com/f/987654');
    assert.match(out.files[1].token, /^https:\/\/ctfile\.com\/d\/2-abc\?.*d=555/);
    assert.match(out.files[1].token, /fk=aa11bb22/);
  } finally {
    fake.restore();
  }
});

test('分享取链：wait_seconds 等待 → get_down_url.php（ctfile.dart:646-683）', async () => {
  const waits = [];
  const fake = installFake((method, url) => {
    if (url.startsWith('https://webapi.ctfile.com/getfile.php?')) {
      return okCode({
        file: { file_id: '123456', file_name: 'a.zip', file_size: 100, file_chk: 'CHK1', userid: '999', start_time: 1700000000, wait_seconds: 2 },
      });
    }
    if (url.startsWith('https://webapi.ctfile.com/get_down_url.php?')) {
      const q = new URL(url).searchParams;
      assert.deepEqual(
        { uid: q.get('uid'), fid: q.get('fid'), file_chk: q.get('file_chk'), start_time: q.get('start_time'), wait_seconds: q.get('wait_seconds') },
        { uid: '999', fid: '123456', file_chk: 'CHK1', start_time: '1700000000', wait_seconds: '2' },
      );
      return okCode({ download_url: 'https://down.ctfile.com/file', file_size: 100 });
    }
    return null;
  });
  try {
    const { driver } = newDriver({ delay: async (ms) => waits.push(ms) });
    const { share, files } = await driver.shareResolve({ url: 'https://www.400gb.com/f/123456', password: '' });
    const spec = await driver.shareFileUrl({ share, file: files[0] });
    assert.equal(spec.url, 'https://down.ctfile.com/file');
    assert.equal(spec.expectedSize, 100);
    assert.equal(spec.guestDownload, true);
    assert.deepEqual(waits, [2000]);
  } finally {
    fake.restore();
  }
});

test('分享需要安全验证：423 captcha_altcha → NeedWeb 托管页（ctfile.dart:429-445）', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith('https://webapi.ctfile.com/getfile.php?')) {
      return { status: 200, body: JSON.stringify({ code: 423, file: { error_type: 'captcha_altcha', captcha_type: 'altcha' } }) };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.shareResolve({ url: 'https://www.400gb.com/f/123456' }),
      (e) => {
        assert.ok(e instanceof NeedWeb);
        assert.match(e.message, /安全验证/);
        assert.match(e.web.url, /^https:\/\/h5\.ctfile\.com\/captcha\/altcha\.html\?source=urlweb&action=share_passcode/);
        assert.match(e.web.script, /ctfile-captcha/);
        return true;
      },
    );
  } finally {
    fake.restore();
  }
});

test('分享密码错误 / 不支持的验证方式文案', async () => {
  let body = { code: 423, file: { error_type: 'captcha_cap' } };
  const fake = installFake((method, url) =>
    url.startsWith('https://webapi.ctfile.com/getfile.php?') ? { status: 200, body: JSON.stringify(body) } : null,
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://www.400gb.com/f/123456' }), /城通分享验证方式暂不支持/);
    body = { code: 423, file: { error_type: 'passcode_wrong', message: '' } };
    await assert.rejects(driver.shareResolve({ url: 'https://www.400gb.com/f/123456' }), /请输入正确的城通分享访问密码/);
  } finally {
    fake.restore();
  }
});

test('check 恒为 unsupported', async () => {
  const { driver } = newDriver();
  assert.equal(await driver.check({ item: { url: 'https://www.400gb.com/f/123456' } }), 'unsupported');
});

test('托管页 pollScript：装桥 + 采集一体（h5 域守卫）', () => {
  const challenge = new CtfileCaptchaChallenge('turnstile', { share: true });
  const script = challenge.pollScript;
  assert.match(script, /__asterCtfileCaptureInstalled/);
  assert.match(script, /ctfile-turnstile/);
  assert.match(script, /window === window\.top/);
  const proof = challenge.proofFromMessage({ source: 'ctfile-turnstile', type: 'turnstile', event: 'success', token: 'a'.repeat(20) });
  assert.equal(proof.belongsTo(challenge), true);
  assert.deepEqual(proof.fields, { turnstile_token: 'a'.repeat(20) });
  assert.equal(challenge.proofFromMessage({ source: 'other', type: 'turnstile', event: 'success', token: 'a' }), null);
});
