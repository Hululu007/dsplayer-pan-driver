'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { WopanDriver, PROTOCOL, encryptParam, protocolHeader, personalCloudDate } = require('../lib/drivers/wopan');
const { LoginRequired } = require('../lib/core/errors');
const { aesCbc, md5 } = require('../lib/core/crypto');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const UA_POOL = 'UA-POOL-1';
const IV = Buffer.from(PROTOCOL.iv, 'utf8');
const ACCESS = 'A'.repeat(32);
const REFRESH = 'R'.repeat(32);
const DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const newDriver = () => ({
  driver: new WopanDriver({
    now: () => FIXED,
    pool: { next: () => ({ value: UA_POOL, model: 'chrome', version: '131' }) },
  }),
});

/** 联通协议响应形态：{STATUS, RSP:{RSP_CODE, RSP_DESC, DATA}}（wopan.dart:236-243）。 */
const wp = (rsp0, status = 200) => ({ status, body: { STATUS: '200', RSP: { RSP_CODE: '0000', RSP_DESC: '成功', ...rsp0 } } });

/** RSP.DATA 载荷按渠道密钥加密（wopan.dart:51-55：api-user → clientSecret，其余 → accessToken 前 16 位）。 */
function dataOf(payload, { channel = 'api-user', access = '', client = PROTOCOL.clientId } = {}) {
  const key = channel === 'api-user' ? (client === PROTOCOL.webClientId ? PROTOCOL.webClientSecret : PROTOCOL.clientSecret) : access.slice(0, 16);
  return Buffer.from(aesCbc(true, Buffer.from(JSON.stringify(payload), 'utf8'), Buffer.from(key, 'utf8'), IV)).toString('base64');
}

const decrypt = (param, key) =>
  JSON.parse(Buffer.from(aesCbc(false, Buffer.from(param, 'base64'), Buffer.from(key, 'utf8'), IV)).toString('utf8'));

const AUTH = { primary: REFRESH, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 3600_000) };

test('fieldsFrom / normalize：JSON 与裸 refresh_token（wenxi web_tokens.dart:74-88）', () => {
  const { driver } = newDriver();
  const fields = driver.fieldsFrom(JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH }));
  assert.equal(fields.primary, REFRESH);
  assert.equal(fields.refreshToken, REFRESH);
  assert.equal(fields.accessToken, ACCESS);
  assert.equal(fields.authType, 'webToken');
  const bare = driver.fieldsFrom(` Bearer ${REFRESH} `);
  assert.deepEqual(bare, { primary: REFRESH, refreshToken: REFRESH, authType: 'webToken' });
  assert.equal(driver.plausible(REFRESH), true);
  assert.equal(driver.plausible('short'), false);
  assert.equal(driver.normalize(JSON.stringify({ refresh_token: REFRESH })), REFRESH);
  assert.throws(() => driver.normalize('nope'), /refresh_token/);
});

test('shareId：query surl/shareId 或 /s/ 路径（auth.dart:573-577）', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://pan.wo.cn/s/abcDEF_-123'), 'abcDEF_-123');
  assert.equal(driver.shareId('https://pan.wo.cn/share?shareId=SH9'), 'SH9');
  assert.equal(driver.shareId('https://pan.wo.cn/link?surl=SH8'), 'SH8');
  // wenxi _queryId 区分大小写：小写 shareid 不被识别为分享 ID
  assert.equal(driver.shareId('https://pan.wo.cn/share?shareid=SH9'), null);
  assert.equal(driver.shareId('https://www.pan.wo.cn/s/x1'), 'x1');
  assert.equal(driver.shareId('https://evil.com/s/abc'), null);
  assert.equal(driver.shareId('ftp://pan.wo.cn/s/abc'), null);
});

test('probe：解密业务参数、池 UA 替换、容量回填（wopan.dart:477-495）', async () => {
  const fake = installFake((method, url) => {
    if (url === `${PROTOCOL.origin}/api-user/dispatcher`) {
      return wp({ DATA: dataOf({ userId: 'u9', userName: '联通用户' }, { channel: 'api-user' }) });
    }
    if (url === `${PROTOCOL.origin}/wohome/dispatcher`) {
      return wp({ DATA: dataOf({ usageInfo: { byteUsedSize: 10, byteTotalSize: 100 } }, { channel: 'wohome', access: ACCESS }) });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '联通用户', used: 10, total: 100 });
    const user = fake.calls[0];
    assert.equal(user.url, `${PROTOCOL.origin}/api-user/dispatcher`);
    const body = JSON.parse(user.options.body);
    assert.equal(body.header.key, 'AppQueryUser');
    assert.equal(body.header.channel, 'api-user');
    // sign = md5(key+resTime+reqSeq+channel)（wopan.dart:117-119）
    assert.equal(body.header.sign, md5(`${body.header.key}${body.header.resTime}${body.header.reqSeq}api-user`));
    // 普通浏览器 UA 被池身份替换（cloud_browser_ua.dart:100-111）
    assert.equal(user.options.headers['User-Agent'], UA_POOL);
    assert.equal(user.options.headers.Accesstoken, ACCESS);
    // api-user 渠道：clientId 在 body 层；AppQueryUser 的 param 附加 accessToken（wopan.dart:329-341、449-452）
    assert.equal(body.body.clientId, PROTOCOL.clientId);
    assert.deepEqual(decrypt(body.body.param, PROTOCOL.clientSecret), { accessToken: ACCESS });
    const usage = fake.calls[1];
    const usageParam = decrypt(JSON.parse(usage.options.body).body.param, ACCESS.slice(0, 16));
    assert.deepEqual(usageParam, { clientId: PROTOCOL.clientId, phoneNum: 'u9' });
    assert.deepEqual(out.authPatch, { userId: 'u9' });
  } finally {
    fake.restore();
  }
});

test('登录过期先续期：AppRefreshToken → 字段回填 authPatch（wopan.dart:402-426）', async () => {
  const fake = installFake((method, url, options) => {
    const key = JSON.parse(options.body).header.key;
    if (key === 'AppRefreshToken') {
      const param = decrypt(JSON.parse(options.body).body.param, PROTOCOL.clientSecret);
      assert.deepEqual(param, { refreshToken: REFRESH, clientSecret: PROTOCOL.clientSecret });
      return wp({ DATA: dataOf({ access_token: ACCESS, refresh_token: REFRESH, expires_in: 7200 }, { channel: 'api-user' }) });
    }
    if (key === 'AppQueryUser') {
      assert.equal(options.headers.Accesstoken, ACCESS, '续期后的新 access 生效');
      return wp({ DATA: dataOf({ userId: 'u9', userName: '联通用户' }, { channel: 'api-user' }) });
    }
    if (key === 'QueryCloudUsageInfo') {
      return wp({ DATA: dataOf({ usageInfo: { byteUsedSize: 1, byteTotalSize: 2 } }, { channel: 'wohome', access: ACCESS }) });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH, expiresAt: String(FIXED - 1) } });
    assert.equal(fake.calls[0].url, `${PROTOCOL.origin}/api-user/dispatcher`);
    assert.equal(out.authPatch.expiresAt, String(FIXED + 7200_000));
    assert.equal(out.authPatch.userId, 'u9');
  } finally {
    fake.restore();
  }
});

test('无续期凭据判登录失效；401 强刷一次后重试（wopan.dart:442-474）', async () => {
  let usage = 0;
  const fake = installFake((method, url, options) => {
    const key = JSON.parse(options.body).header.key;
    if (key === 'AppRefreshToken') {
      return wp({ DATA: dataOf({ access_token: `${ACCESS}NEW`, refresh_token: REFRESH, expires_in: 60 }, { channel: 'api-user' }) });
    }
    if (key === 'QueryCloudUsageInfo') {
      usage += 1;
      return usage === 1
        ? { status: 401, body: 'denied' }
        : wp({ DATA: dataOf({ usageInfo: { byteUsedSize: 1, byteTotalSize: 2 } }, { channel: 'wohome', access: `${ACCESS}NEW` }) });
    }
    return wp({ DATA: dataOf({ userId: 'u9', userName: 'N' }, { channel: 'api-user' }) });
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.probe({ auth: { primary: REFRESH, accessToken: ACCESS, expiresAt: String(FIXED - 1) } }),
      LoginRequired,
    );
    const out = await driver.probe({ auth: AUTH });
    assert.equal(usage, 2);
    assert.equal(out.authPatch.accessToken, `${ACCESS}NEW`);
  } finally {
    fake.restore();
  }
});

test('分享解析：短链跳转 → ShareFileDetail，参数与文件映射（wopan.dart:132-316）', async () => {
  const fake = installFake((method, url, options) => {
    if (method === 'GET' && url.startsWith('https://panservice.mail.wo.cn/s/abcd1234')) {
      return { status: 302, body: '', headers: { location: ['https://panservice.mail.wo.cn/s/abcd1234?shareid=SH123&sharecode=8888'] } };
    }
    if (url === `${PROTOCOL.origin}/wohome/dispatcher`) {
      const body = JSON.parse(options.body);
      assert.equal(body.header.key, 'ShareFileDetail');
      assert.equal(body.header.channel, '100002');
      assert.equal(body.body.clientId, PROTOCOL.clientId);
      assert.equal(body.body.secretType, 'ClientSecret');
      assert.deepEqual(decrypt(body.body.param, PROTOCOL.clientSecret), { shareId: 'SH123', shareCode: '8888' });
      return wp({
        DATA: dataOf(
          [{ id: 'f1', name: 'a.mp4', type: 1, size: 10, fid: 'FID1', fileType: '1', createTime: '20240102103000', thumbUrl: 't.png' }],
          { channel: 'api-user' },
        ),
      });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://pan.wo.cn/s/abcd1234', auth: null });
    assert.equal(out.share.rootId, '0');
    assert.equal(out.share.metadata.shareId, 'SH123');
    assert.equal(out.share.metadata.passcode, '8888');
    assert.deepEqual(out.files[0], {
      id: 'f1',
      name: 'a.mp4',
      displayName: null,
      isDirectory: false,
      size: 10,
      parentId: '0',
      token: '{"fid":"FID1","fileType":"1"}',
      modifiedAt: '2024-01-02 10:30:00',
      thumbnailUrl: 't.png',
      hashType: null,
      hashValue: null,
    });
  } finally {
    fake.restore();
  }
});

test('分享解析：提取码缺失且分享已删除 → 130013 文案（wopan.dart:238-243）', async () => {
  const fake = installFake((method, url) => {
    if (method === 'GET') return { status: 302, body: '', headers: { location: ['https://panservice.mail.wo.cn/page?shareid=SH1'] } };
    if (url === `${PROTOCOL.origin}/wohome/dispatcher`) {
      return { status: 200, body: { STATUS: '200', RSP: { RSP_CODE: '130013', RSP_DESC: '文件不存在', DATA: '' } } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://pan.wo.cn/s/x', auth: null }), /文件已删除或分享已取消/);
  } finally {
    fake.restore();
  }
});

test('分享子目录：游客被拒，登录后 QueryShareFiles（wopan.dart:290-316）', async () => {
  const { driver } = newDriver();
  const share = { mode: 'share', rootId: '0', metadata: { shareId: 'SH1', passcode: '', clientId: PROTOCOL.clientId } };
  await assert.rejects(driver.shareList({ share, parent: 'd1', auth: null }), LoginRequired);
  const fake = installFake((method, url, options) => {
    const body = JSON.parse(options.body);
    assert.equal(body.header.key, 'QueryShareFiles');
    const param = decrypt(body.body.param, ACCESS.slice(0, 16));
    assert.deepEqual(param, { clientId: PROTOCOL.clientId, directoryId: 'd1', id: 'SH1' });
    return wp({ DATA: dataOf({ files: [{ id: 'd9', name: '子目录', type: 0, fid: 'D9', fileType: '0' }] }, { channel: 'wohome', access: ACCESS }) });
  });
  try {
    const out = await driver.shareList({ share, parent: 'd1', auth: AUTH });
    assert.equal(out.files[0].isDirectory, true);
    assert.deepEqual(out.authPatch, {});
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：QueryAllFiles 分页（wopan.dart:581-612）', async () => {
  const fake = installFake((method, url, options) => {
    const body = JSON.parse(options.body);
    assert.equal(body.header.key, 'QueryAllFiles');
    const param = decrypt(body.body.param, ACCESS.slice(0, 16));
    assert.deepEqual(param, { clientId: PROTOCOL.clientId, spaceType: '0', parentDirectoryId: '0', pageNum: 0, pageSize: 100, sortRule: 1 });
    return wp({
      DATA: dataOf({ files: [{ id: 'root', name: '全部文件', type: 0, fid: 'R', fileType: '0' }] }, { channel: 'wohome', access: ACCESS }),
    });
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: '0', auth: AUTH });
    assert.equal(out.files[0].isDirectory, true);
    assert.equal(out.files[0].id, 'root');
  } finally {
    fake.restore();
  }
});

test('个人盘取链：V2 直链 + 头组（wopan.dart:614-724）', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith('https://hydownload.pan.wo.cn/')) {
      return { status: 206, body: '', headers: { 'content-range': ['bytes 0-0/100'] } };
    }
    const body = JSON.parse(options.body);
    assert.equal(body.header.key, 'GetDownloadUrlV2');
    const param = decrypt(body.body.param, ACCESS.slice(0, 16));
    assert.deepEqual(param, { clientId: PROTOCOL.clientId, type: '1', fidList: ['FID1'] });
    return wp({
      DATA: dataOf({ list: [{ fid: 'FID1', downloadUrl: 'https://hydownload.pan.wo.cn/a.mp4?sign=1' }] }, { channel: 'wohome', access: ACCESS }),
    });
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({
      file: { id: 'f1', name: 'a.mp4', size: 100, isDirectory: false, parentId: '0', token: '{"fid":"FID1","fileType":"1"}' },
      auth: AUTH,
    });
    assert.equal(out.url, 'https://hydownload.pan.wo.cn/a.mp4?sign=1');
    assert.deepEqual(out.headers, { 'User-Agent': DESKTOP_UA, Referer: 'https://pan.wo.cn/' });
    assert.equal(out.expectedSize, 100);
    const peek = fake.calls.find((c) => c.url.startsWith('https://hydownload'));
    assert.equal(peek.options.headers.Range, 'bytes=0-0');
  } finally {
    fake.restore();
  }
});

test('个人盘取链：V2 节点失效 → V1 → hydownload 换 tjdownload（wopan.dart:688-716）', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith('https://hydownload.pan.wo.cn/')) return { status: 206, body: '', headers: { 'content-range': ['bytes 0-0/999'] } };
    if (url.startsWith('https://tjdownload.pan.wo.cn/')) return { status: 206, body: '', headers: { 'content-range': ['bytes 0-0/100'] } };
    const body = JSON.parse(options.body);
    if (body.header?.key === 'GetDownloadUrlV2' || body.header?.key === 'GetDownloadUrl') {
      return wp({
        DATA: dataOf({ list: [{ fid: 'FID1', downloadUrl: 'https://hydownload.pan.wo.cn/a.mp4' }] }, { channel: 'wohome', access: ACCESS }),
      });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalFileUrl({
      file: { id: 'f1', name: 'a.mp4', size: 100, isDirectory: false, parentId: '0', token: '{"fid":"FID1","fileType":"1"}' },
      auth: AUTH,
    });
    assert.equal(out.url, 'https://tjdownload.pan.wo.cn/a.mp4');
  } finally {
    fake.restore();
  }
});

test('check：有效 / 失效 130013 / 需验证码 / 提取码错 / 非本家（_wopan）', async () => {
  let detail = wp({ DATA: dataOf([{ id: 'f1', type: 1 }], { channel: 'api-user' }) });
  const fake = installFake((method, url) => {
    if (url === `${PROTOCOL.origin}/wohome/dispatcher`) return detail;
    if (url.startsWith('https://panservice.mail.wo.cn/')) {
      return { status: 302, body: '', headers: { location: ['https://panservice.mail.wo.cn/page?shareid=SH1'] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://pan.wo.cn/s/xyz' } }), 'ok');
    detail = { status: 200, body: { STATUS: '200', RSP: { RSP_CODE: '130013', RSP_DESC: '分享已取消', DATA: '' } } };
    assert.equal(await driver.check({ item: { url: 'https://pan.wo.cn/s/xyz' } }), 'bad');
    detail = { status: 200, body: { STATUS: '200', RSP: { RSP_CODE: '9999', RSP_DESC: '请完成安全验证', DATA: '' } } };
    assert.equal(await driver.check({ item: { url: 'https://pan.wo.cn/s/xyz' } }), 'uncertain');
    detail = { status: 200, body: { STATUS: '200', RSP: { RSP_CODE: '9999', RSP_DESC: '提取码错误', DATA: '' } } };
    assert.equal(await driver.check({ item: { url: 'https://pan.wo.cn/s/xyz', password: '1' } }), 'locked');
    assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/1abc' } }), 'uncertain');
    const call = fake.urls('/wohome/dispatcher')[0];
    assert.equal(call.options.headers.Cookie, undefined, '检测绝不带账号 Cookie');
  } finally {
    fake.restore();
  }
});

test('check：短链跳转后取 shareid 再检测', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith('https://panservice.mail.wo.cn/s/xyz')) {
      return { status: 302, body: '', headers: { location: ['https://panservice.mail.wo.cn/s/xyz?shareid=SH2'] } };
    }
    if (url === `${PROTOCOL.origin}/wohome/dispatcher`) {
      return wp({ DATA: dataOf([{ id: 'f1', type: 1 }], { channel: 'api-user' }) });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://pan.wo.cn/s/xyz' } }), 'ok');
  } finally {
    fake.restore();
  }
});

test('短信登录：sendMessageCodeBase → LoginByMobileV2 → 凭据（wopan_login.dart:24-117）', async () => {
  const fake = installFake((method, url, options) => {
    const body = JSON.parse(options.body);
    if (url.endsWith('/api-user/sendMessageCodeBase')) {
      assert.equal(options.headers['X-PATH'], '/h5/wocloud_ai/login');
      assert.equal(options.headers['Client-Id'], PROTOCOL.webClientId);
      assert.deepEqual(body, {
        func: 'app_send',
        clientId: PROTOCOL.webClientId,
        param: encryptParam({ operateType: '1', phone: '13800138000' }, 'api-user', '', PROTOCOL.webClientId),
      });
      return wp({ DATA: '' });
    }
    if (body.header.key === 'LoginByMobileV2') {
      assert.equal(options.headers['Client-Id'], PROTOCOL.webClientId);
      assert.equal(body.header.sign, md5(`${body.header.key}${body.header.resTime}${body.header.reqSeq}api-user`));
      assert.deepEqual(decrypt(body.body.param, PROTOCOL.webClientSecret), {
        clientSecret: PROTOCOL.webClientSecret,
        phone: '13800138000',
        smsCode: '654321',
      });
      return wp({
        DATA: dataOf({ access_token: ACCESS, refresh_token: REFRESH, expires_in: 7200 }, { channel: 'api-user', client: PROTOCOL.webClientId }),
      });
    }
    if (body.header.key === 'AppQueryUser') {
      assert.equal(options.headers['Client-Id'], PROTOCOL.webClientId, '短信凭据走 H5 客户端头');
      return wp({ DATA: dataOf({ userId: 'u1', userName: '联通用户' }, { channel: 'api-user', client: PROTOCOL.webClientId }) });
    }
    if (body.header.key === 'QueryCloudUsageInfo') {
      return wp({ DATA: dataOf({ usageInfo: { byteUsedSize: 0, byteTotalSize: 1 } }, { channel: 'wohome', access: ACCESS }) });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    assert.equal(step.kind, 'sms');
    assert.equal(step.mobile, '138****8000');
    const done = await driver.loginPoll({ input: { code: ' 654321 ' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.clientId, PROTOCOL.webClientId);
    assert.equal(done.credentials.username, '13800138000');
    assert.equal(done.credentials.primary, REFRESH);
    assert.equal(done.credentials.expiresAt, String(FIXED + 7200_000));
    assert.equal(done.account.name, '联通用户');
  } finally {
    fake.restore();
  }
});

test('短信登录失败分支：验证码错 / 手机号格式', async () => {
  const { driver } = newDriver();
  await assert.rejects(driver.loginStart({ mode: 'sms', input: { mobile: '12345' }, data: {} }), /正确的手机号/);
  const fake = installFake((method, url) => {
    if (url.endsWith('/sendMessageCodeBase')) return wp({ DATA: '' });
    if (url.endsWith('/api-user/dispatcher')) {
      return { status: 200, body: { STATUS: '200', RSP: { RSP_CODE: '9999', RSP_DESC: '验证码错误', DATA: '' } } };
    }
    return null;
  });
  try {
    const data = {};
    await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    await assert.rejects(driver.loginPoll({ input: { code: '12345' }, data }), /6位短信验证码/);
    await assert.rejects(driver.loginPoll({ input: { code: '111111' }, data }), /短信验证码错误、已过期或登录受限/);
  } finally {
    fake.restore();
  }
});

test('网页登录：webResult.value → 凭据；不合格回 web 步骤', async () => {
  const fake = installFake((method, url) => {
    if (url === `${PROTOCOL.origin}/api-user/dispatcher`) {
      return wp({ DATA: dataOf({ userId: 'u1', userName: '网页用户' }, { channel: 'api-user' }) });
    }
    if (url === `${PROTOCOL.origin}/wohome/dispatcher`) {
      return wp({ DATA: dataOf({ usageInfo: { byteUsedSize: 0, byteTotalSize: 1 } }, { channel: 'wohome', access: ACCESS }) });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, `${PROTOCOL.origin}/h5/wocloud_ai/login`);
    assert.match(step.web.script, /sessionStorage/);
    const again = await driver.loginPoll({ input: { webResult: { value: '' } }, data });
    assert.equal(again.kind, 'web');
    const done = await driver.loginPoll({ input: { webResult: { value: JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH }) } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, REFRESH);
    assert.equal(done.account.name, '网页用户');
  } finally {
    fake.restore();
  }
});

test('协议头与时间归一（wopan.dart:107-122、personalCloudDate）', () => {
  assert.deepEqual(protocolHeader('ch', 'K', 123, 4), {
    key: 'K',
    resTime: 123,
    reqSeq: 4,
    channel: 'ch',
    sign: md5('K1234ch'),
    version: '',
  });
  assert.equal(personalCloudDate('20240102'), '2024-01-02');
  assert.equal(personalCloudDate('20240102103000'), '2024-01-02 10:30:00');
  assert.equal(personalCloudDate('2024-01-02'), '2024-01-02');
  assert.equal(personalCloudDate('2024-01-02 03:04:05'), '2024-01-02 03:04:05');
});

test('分享子目录：重复 id 去重（JS Set.add 语义修正，wopan.dart:310-315）', async () => {
  const { driver } = newDriver();
  const share = { mode: 'share', rootId: '0', metadata: { shareId: 'SH1', passcode: '', clientId: PROTOCOL.clientId } };
  const fake = installFake((method, url, options) => {
    const body = JSON.parse(options.body);
    assert.equal(body.header.key, 'QueryShareFiles');
    return wp({
      DATA: dataOf({
        files: [
          { id: 'f1', name: '重复项', type: 1, fid: 'F1', fileType: '0' },
          { id: 'f1', name: '重复项', type: 1, fid: 'F1', fileType: '0' },
          { id: 'f2', name: '另一项', type: 1, fid: 'F2', fileType: '0' },
        ],
      }, { channel: 'wohome', access: ACCESS }),
    });
  });
  try {
    const out = await driver.shareList({ share, parent: 'd1', auth: AUTH });
    assert.deepEqual(out.files.map((f) => f.id), ['f1', 'f2']);
  } finally {
    fake.restore();
  }
});
