'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ILanzouDriver, encrypt } = require('../lib/drivers/ilanzou');
const { LoginRequired } = require('../lib/core/errors');
const { aesEcb } = require('../lib/core/crypto');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const UA_STUB = 'UA-STUB';
const UUID = 'abcDEF123';
const TOKEN = 'apptoken_1234567890ABCDEF';
const AUTH = { primary: TOKEN, accessToken: TOKEN, uuid: UUID, username: 'u@x.com', password: 'pwd12345' };

const newDriver = () => ({
  driver: new ILanzouDriver({
    now: () => FIXED,
    pool: { next: () => ({ value: UA_STUB, model: 'chrome', version: '153' }) },
  }),
});

/** 优享响应形态：{code:200, uuid/list/map/data…}（ilanzou.dart:108-121）。 */
const ok = (payload) => ({ status: 200, body: JSON.stringify({ code: 200, ...payload }) });

const decryptHex = (hex) =>
  Buffer.from(aesEcb(false, Buffer.from(hex, 'hex'), Buffer.from('lanZouY-disk-app', 'utf8'))).toString('utf8');

test('encrypt：AES-128-ECB 小写 hex（ilanzou.dart:30-44）', () => {
  const hex = encrypt('file1|u9');
  assert.match(hex, /^[0-9a-f]+$/);
  assert.equal(hex.length % 32, 0);
  assert.equal(decryptHex(hex), 'file1|u9');
});

test('fieldsFrom / normalize：appToken 裸串与 JSON（web_tokens.dart _ilanzouFields）', () => {
  const { driver } = newDriver();
  const bare = driver.fieldsFrom(` ${TOKEN} `);
  assert.deepEqual(bare, { primary: TOKEN, accessToken: TOKEN, authType: 'webToken' });
  const json = driver.fieldsFrom(JSON.stringify({ appToken: TOKEN, uuid: UUID }));
  assert.deepEqual(json, { primary: TOKEN, accessToken: TOKEN, authType: 'webToken', uuid: UUID });
  assert.equal(driver.plausible(TOKEN), true);
  assert.equal(driver.plausible('x'), false);
  assert.equal(driver.normalize(JSON.stringify({ appToken: TOKEN, uuid: UUID })), TOKEN);
  assert.throws(() => driver.normalize('short'), /appToken/);
});

test('shareId：/s/ 路径识别（auth.dart:568）；不支持分享解析', async () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://www.ilanzou.com/s/abcXYZ01'), 'abcXYZ01');
  assert.equal(driver.shareId('https://ilanzou.com/s/x-9_y'), 'x-9_y');
  assert.equal(driver.shareId('https://evil.com/s/abc'), null);
  await assert.rejects(driver.shareResolve({ url: 'https://www.ilanzou.com/s/abcXYZ01' }), /不支持分享链接解析/);
  await assert.rejects(driver.shareList({ share: {}, parent: '' }), /不支持分享链接解析/);
  await assert.rejects(driver.shareFileUrl({ share: {}, file: {} }), /不支持分享链接解析/);
  assert.equal(await driver.check({ item: { url: 'https://www.ilanzou.com/s/abcXYZ01' } }), 'unsupported');
});

test('账号密码登录：getUuid → login → 账号校验（ilanzou.dart:123-161）', async () => {
  const fake = installFake((method, url, options) => {
    const u = new URL(url);
    assert.equal(options.headers['User-Agent'], UA_STUB, '普通浏览器 UA 换成池身份');
    assert.equal(options.headers.Origin, 'https://www.ilanzou.com');
    assert.equal(u.searchParams.get('devCode'), u.searchParams.get('uuid'));
    if (u.pathname === '/unproved/getUuid') {
      assert.equal(decryptHex(u.searchParams.get('timestamp')), String(FIXED));
      return ok({ uuid: UUID });
    }
    if (u.pathname === '/unproved/login') {
      assert.deepEqual(JSON.parse(options.body), { loginName: 'u@x.com', loginPwd: 'pwd12345' });
      assert.equal(u.searchParams.get('extra'), '2');
      return ok({ data: { appToken: TOKEN } });
    }
    if (u.pathname === '/proved/user/account/map') {
      return ok({ map: { userId: 'u9', account: 'u@x.com', nickName: '优享用户', usedSize: 10, totalSize: 100, vipSize: 20, rewardSize: 1 } });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'password', input: { username: ' u@x.com ', password: 'pwd12345' }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'passwordToken');
    assert.equal(done.credentials.uuid, UUID);
    assert.equal(done.account.name, '优享用户');
    assert.equal(done.account.used, 10 * 1024);
    assert.equal(done.account.total, 121 * 1024);
  } finally {
    fake.restore();
  }
});

test('登录失败分支：账号密码缺失 / token 缺失', async () => {
  const { driver } = newDriver();
  await assert.rejects(driver.loginStart({ mode: 'password', input: { username: '', password: 'p' }, data: {} }), /请输入蓝奏优享账号和密码/);
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/unproved/getUuid') return ok({ uuid: UUID });
    if (u.pathname === '/unproved/login') return ok({ data: {} });
    return null;
  });
  try {
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'u@x.com', password: 'p' }, data: {} }),
      /未返回登录凭据/,
    );
  } finally {
    fake.restore();
  }
});

test('网页登录：webResult.value → 凭据；不合格回 web 步骤', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/unproved/getUuid') return ok({ uuid: UUID });
    if (u.pathname === '/proved/user/account/map') {
      return ok({ map: { userId: 'u1', nickName: '网页用户', usedSize: 0, totalSize: 1, vipSize: 0, rewardSize: 0 } });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://www.ilanzou.com/#/login');
    assert.match(step.web.script, /disk-pc-vuex/);
    assert.deepEqual(step.web.storageOrigins, ['https://www.ilanzou.com', 'https://ilanzou.com']);
    const again = await driver.loginPoll({ input: { webResult: { value: '' } }, data });
    assert.equal(again.kind, 'web');
    const done = await driver.loginPoll({ input: { webResult: { value: JSON.stringify({ appToken: TOKEN, uuid: UUID }) } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, TOKEN);
    assert.equal(done.account.name, '网页用户');
  } finally {
    fake.restore();
  }
});

test('直填 appToken 登录', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/unproved/getUuid') return ok({ uuid: UUID });
    if (u.pathname === '/proved/user/account/map') {
      return ok({ map: { userId: 'u1', account: 'acc', usedSize: 1, totalSize: 2, vipSize: 0, rewardSize: 0 } });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'token', input: { raw: TOKEN }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, TOKEN);
    assert.equal(done.credentials.uuid, UUID, '缺 uuid 时自动补设备标识');
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：/proved/record/file/list 翻页（ilanzou.dart:276-327）', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/proved/record/file/list') {
      assert.equal(u.searchParams.get('appToken'), TOKEN);
      assert.equal(u.searchParams.get('folderId'), '0');
      assert.equal(u.searchParams.get('offset'), '1');
      assert.equal(u.searchParams.get('limit'), '60');
      assert.equal(u.searchParams.get('type'), '0');
      assert.equal(u.searchParams.get('extra'), '2');
      return ok({
        list: [
          { fileType: 2, folderId: '11', folderName: '相册', updTime: '2024-02-03 04:05:06' },
          { fileType: 1, fileId: '22', fileName: 'video.mp4', fileSize: 4096, addTime: '2024-01-02' },
        ],
        totalPage: 1,
      });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: '0', auth: AUTH });
    assert.deepEqual(
      out.files.map((f) => [f.id, f.name, f.isDirectory, f.size]),
      [
        ['d:11', '相册', true, 0],
        ['f:22', 'video.mp4', false, 4096 * 1024],
      ],
    );
    assert.equal(out.files[0].modifiedAt, '2024-02-03 04:05:06');
    assert.equal(out.files[1].modifiedAt, '2024-01-02');
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：code -1 判登录过期；无密码凭据拒绝续期', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/unproved/getUuid') return ok({ uuid: UUID });
    if (u.pathname === '/proved/record/file/list') return { status: 200, body: JSON.stringify({ code: -1 }) };
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.personalList({ parent: '0', auth: { primary: TOKEN, accessToken: TOKEN, uuid: UUID } }),
      LoginRequired,
    );
  } finally {
    fake.restore();
  }
});

test('个人盘取链：redirect 30x 直链 + downloadId/auth 加密参数（ilanzou.dart:329-394）', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/proved/user/account/map') {
      return ok({ map: { userId: 'u9', nickName: 'N', usedSize: 0, totalSize: 1, vipSize: 0, rewardSize: 0 } });
    }
    if (u.pathname === '/unproved/file/redirect') {
      assert.equal(u.searchParams.get('downloadId'), encrypt('33|u9'));
      assert.equal(u.searchParams.get('auth'), encrypt(`33|${FIXED}`));
      assert.equal(u.searchParams.get('enable'), '1');
      assert.equal(u.searchParams.get('extra'), null, 'redirect 不带 extra 参数');
      return { status: 302, body: '', headers: { location: ['https://edge.ilanzou.com/file/x?signed=1'] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({
      file: { id: 'f:33', name: 'a.mp4', isDirectory: false },
      auth: { ...AUTH },
    });
    assert.equal(out.url, 'https://edge.ilanzou.com/file/x?signed=1');
    assert.equal(out.headers['Accept-Language'], 'zh-CN');
    assert.equal(out.fileName, 'a.mp4');
    assert.equal(out.expectedSize, null);
    assert.deepEqual(out.authPatch, { userId: 'u9', account: '' });
  } finally {
    fake.restore();
  }
});

test('个人盘取链：JSON url 回退与 401 重登后重试', async () => {
  let redirectCalls = 0;
  let logins = 0;
  const fresh = `fresh_${1}`.padEnd(24, 'x');
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/proved/user/account/map') {
      return ok({ map: { userId: 'u9' } });
    }
    if (u.pathname === '/unproved/login') {
      logins += 1;
      return ok({ data: { appToken: fresh } });
    }
    if (u.pathname === '/unproved/file/redirect') {
      redirectCalls += 1;
      const token = u.searchParams.get('appToken');
      if (redirectCalls === 1) return { status: 401, body: 'denied' };
      assert.equal(token, fresh, '重登后的新 token 生效');
      return ok({ url: 'https://edge.ilanzou.com/file/y' });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({
      file: { id: '44', name: 'b.mp4', isDirectory: false },
      auth: AUTH,
    });
    assert.equal(out.url, 'https://edge.ilanzou.com/file/y');
    assert.equal(logins, 1);
    assert.equal(out.authPatch.primary, fresh);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：JSON code -1 且无密码 → 登录过期', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/unproved/getUuid') return ok({ uuid: UUID });
    if (u.pathname === '/proved/user/account/map') return ok({ map: { userId: 'u9' } });
    if (u.pathname === '/unproved/file/redirect') return ok({ code: -1 });
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.personalFileUrl({ file: { id: '55', name: 'c', isDirectory: false }, auth: { primary: TOKEN, accessToken: TOKEN, uuid: UUID } }),
      LoginRequired,
    );
  } finally {
    fake.restore();
  }
});

test('probe 走账号校验；未登录列目录/取链要求登录', async () => {
  const fake = installFake((method, url) => {
    const u = new URL(url);
    if (u.pathname === '/unproved/getUuid') return ok({ uuid: UUID });
    if (u.pathname === '/proved/user/account/map') {
      return ok({ map: { userId: 'u1', nickname: 'P', usedSize: 2, totalSize: 3, vipSize: 0, rewardSize: 0 } });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH } });
    assert.equal(out.ok, true);
    assert.equal(out.account.name, 'P');
    const { driver: d2 } = newDriver();
    await assert.rejects(d2.personalList({ parent: '0', auth: null }), LoginRequired);
    await assert.rejects(d2.personalFileUrl({ file: { id: '1', isDirectory: false }, auth: null }), LoginRequired);
  } finally {
    fake.restore();
  }
});
