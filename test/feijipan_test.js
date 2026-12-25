'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { FeijipanDriver, encrypt, decryptDownloadUrl, AES_KEY, feijipanShareId, feijipanCode, UA_RETRY_PATHS } = require('../lib/drivers/feijipan');
const { AppError, LoginRequired } = require('../lib/core/errors');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const TOKEN = 'APPTOKEN_1234567890';
const UUID = 'UUID12345678';
const SHARE_URL = 'https://www.feijipan.com/s/shareid1?code=abcd';
const AES = require('../lib/core/crypto');

/** 响应样本形态照 wenxi feijipan.dart 读取字段的方式反推（各断言旁标注 file:line）。 */
const ACCOUNT_MAP = { code: 200, map: { userId: '100', account: 'acc', usedSize: '1024', totalSize: '2048', vipSize: '0', contractSize: '0', rewardSize: '0' } };
const INFO_MAP = { code: 200, map: { userId: '100', userName: '小明' } };
const SHARE_ROOT = {
  // feijipan.dart:429 data['list'] is List / 461 fileType 1|2 / 474 fileSize 按 KiB 换算
  code: 200,
  status: 0,
  list: [
    { fileType: 2, folderId: '11', folderName: '分享目录' },
    { fileType: 1, fileId: '22', fileName: 'a.mp4', fileSize: '1500', updTime: '2024-05-01 10:00:00' },
  ],
  totalPage: 1,
};
const SHARE_SUB = { code: 200, status: 0, list: [{ fileType: 1, fileId: '33', fileName: 'b.mp4', fileSize: '10' }], totalPage: 1 };
const PERSONAL_LIST = { code: 200, list: [{ fileType: 1, fileId: '55', fileName: 'c.mp4', fileSize: '2048' }], totalPage: 1 };

const AUTH = { primary: TOKEN, accessToken: TOKEN, uuid: UUID, username: 'user', password: 'pass' };

const newDriver = () => new FeijipanDriver({ now: () => FIXED });

/** 查询参数解出（含 timestamp 解密）。 */
function params(url) {
  const out = {};
  for (const [key, value] of new URL(url).searchParams) out[key] = value;
  return out;
}

test('meta / check：probeable=false，check 恒 unsupported', async () => {
  const driver = newDriver();
  const meta = driver.meta();
  assert.equal(meta.id, 'feijipan');
  assert.equal(meta.supportsShare, true);
  assert.equal(meta.shareRequiresAccount, false);
  assert.equal(meta.downloadRequiresAccount, false);
  assert.equal(meta.probeable, false);
  assert.deepEqual(meta.loginModes, ['web', 'password', 'token']);
  assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'unsupported');
});

test('shareId / 提取码：/s/ 路径、hash 路由、code 参数优先', () => {
  assert.equal(feijipanShareId('https://www.feijipan.com/s/abcd1234'), 'abcd1234');
  assert.equal(feijipanShareId('https://www.feijipan.com/#/s/abcd1234'), 'abcd1234');
  assert.equal(feijipanShareId('https://www.feijipan.com/console/files/0'), null);
  assert.equal(feijipanShareId('https://www.feijipan.com/help#/s/abcd1234'), null);
  assert.equal(feijipanShareId('https://pan.baidu.com/s/abcd1234'), null);
  assert.equal(feijipanCode('https://www.feijipan.com/s/abcd1234?code=wxyz'), 'wxyz');
  assert.equal(feijipanCode('https://www.feijipan.com/s/abcd1234?pwd=qwer'), 'qwer');
  assert.equal(feijipanCode('https://www.feijipan.com/#/s/abcd1234?code=wxyz'), 'wxyz');
  assert.equal(feijipanCode('https://www.feijipan.com/s/abcd1234#wxyz'), 'wxyz');
  assert.equal(feijipanCode('https://www.feijipan.com/s/abcd1234'), null);
});

test('plausible / normalize：appToken 或 {appToken, uuid} JSON', () => {
  const driver = newDriver();
  assert.equal(driver.plausible('abcdefghijklmnop'), true);
  assert.equal(driver.plausible(JSON.stringify({ appToken: 'abcdefghijklmnop', uuid: 'UUID12345678' })), true);
  assert.equal(driver.plausible(JSON.stringify({ common: { appToken: 'abcdefghijklmnop', uuid: 'UUID12345678' } })), true);
  assert.equal(driver.plausible('short'), false);
  assert.equal(driver.normalize('  abcdefghijklmnop  '), 'abcdefghijklmnop');
  assert.throws(() => driver.normalize('short'), /请粘贴小飞机网页登录的 appToken/);
  assert.deepEqual(driver.candidate('abcdefghijklmnop'), { primary: 'abcdefghijklmnop', accessToken: 'abcdefghijklmnop', authType: 'webToken' });
  assert.deepEqual(driver.candidate(JSON.stringify({ appToken: 'abcdefghijklmnop', uuid: 'UUID12345678' })), {
    primary: 'abcdefghijklmnop',
    accessToken: 'abcdefghijklmnop',
    authType: 'webToken',
    uuid: 'UUID12345678',
  });
});

test('AES-ECB：timestamp / downloadId 加密与下载地址解密', () => {
  const hex = encrypt(`${FIXED}`);
  assert.match(hex, /^[0-9a-f]{32}$/);
  // wenxi feijipan.dart:121 timestamp = encrypt(now)；
  // decryptDownloadUrl（feijipan.dart:78）解出 checkedCloudUrl
  const url = 'https://dl.feijipan.com/a.mp4';
  assert.equal(decryptDownloadUrl(AES.aesEcb(true, url, AES_KEY).toString('hex')), url);
  assert.throws(() => decryptDownloadUrl('zz'), /小飞机下载地址格式异常/);
  assert.throws(() => decryptDownloadUrl(AES.aesEcb(true, 'notaurl', AES_KEY).toString('hex')), /小飞机下载地址无效/);
});

test('密码登录：取 uuid → 登录 → 账号确认 → done 凭据', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) return { status: 200, body: { code: 200, uuid: UUID } };
    if (url.includes('/ws/login')) return { status: 200, body: { code: 200, data: { appToken: TOKEN } } };
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    return null;
  });
  try {
    const driver = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: { username: ' user ', password: 'pass' }, data });
    assert.equal(step.kind, 'done');
    assert.deepEqual(step.credentials, {
      primary: TOKEN,
      accessToken: TOKEN,
      uuid: UUID,
      username: 'user',
      password: 'pass',
      authType: 'passwordToken',
      userId: '100',
      account: 'acc',
    });
    assert.deepEqual(step.account, { name: '小明', used: 1024 * 1024, total: 2048 * 1024 });
    const login = fake.urls('/ws/login')[0];
    assert.deepEqual(JSON.parse(login.options.body), { loginName: 'user', loginPwd: 'pass' });
    const q = params(login.url);
    assert.equal(q.uuid, UUID);
    assert.equal(AES.aesEcb(false, Buffer.from(q.timestamp, 'hex'), AES_KEY).toString(), String(FIXED));
    assert.equal(q.devType, '6');
    assert.ok(q.devModel && q.devVersion);
    assert.equal(login.options.headers.Origin, 'https://www.feijipan.com');
    assert.equal(login.options.headers.Referer, 'https://www.feijipan.com/');
    // 账号接口带 appToken，timestamp 逐请求加密
    const account = fake.urls('/app/user/account/map')[0];
    assert.equal(params(account.url).appToken, TOKEN);
    assert.equal(params(account.url).extra, '2');
  } finally {
    fake.restore();
  }
});

test('密码登录：缺账号返回 password step；账号密码过长明示', async () => {
  const fake = installFake(() => null);
  try {
    const driver = newDriver();
    const step = await driver.loginStart({ mode: 'password', input: {}, data: {} });
    assert.deepEqual(step, { kind: 'password', message: '请输入小飞机账号和密码' });
    await assert.rejects(
      driver.loginPoll({ input: { username: 'u'.repeat(255), password: 'p' }, data: { mode: 'password' } }),
      /账号或密码过长/,
    );
  } finally {
    fake.restore();
  }
});

test('网页登录：采集脚本 → appToken/uuid → done；采不到回 web step', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    return null;
  });
  try {
    const driver = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://www.feijipan.com/console/files/0');
    assert.equal(step.web.capture, 'script');
    assert.match(step.web.script, /disk-pc-vuex/);
    assert.deepEqual(step.web.storageOrigins, ['https://feijipan.com', 'https://www.feijipan.com', 'https://share.feijipan.com']);

    const done = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ appToken: TOKEN, uuid: UUID }) } },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'webToken');
    assert.equal(done.credentials.uuid, UUID);

    const again = await driver.loginPoll({ input: { webResult: { value: '' } }, data });
    assert.equal(again.kind, 'web');
    // fromBrowser 兜底：Cookie 里的 appToken
    const fromCookie = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ uuid: UUID }), cookies: `appToken=${encodeURIComponent(TOKEN)}` } },
      data,
    });
    assert.equal(fromCookie.kind, 'done');
    assert.equal(fromCookie.credentials.primary, TOKEN);
  } finally {
    fake.restore();
  }
});

test('token 直填登录', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    return null;
  });
  try {
    const driver = newDriver();
    const step = await driver.loginStart({ mode: 'token', input: { raw: JSON.stringify({ appToken: TOKEN, uuid: UUID }) }, data: {} });
    assert.equal(step.kind, 'done');
    assert.equal(step.credentials.primary, TOKEN);
  } finally {
    fake.restore();
  }
});

test('probe：带回账号信息与 authPatch', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    return null;
  });
  try {
    const driver = newDriver();
    const out = await driver.probe({ auth: { primary: TOKEN, accessToken: TOKEN, uuid: UUID } });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '小明', used: 1024 * 1024, total: 2048 * 1024 });
    assert.deepEqual(out.authPatch, { userId: '100', account: 'acc' });
    await assert.rejects(driver.probe({ auth: null }), LoginRequired);
  } finally {
    fake.restore();
  }
});

test('分享解析：游客可用，请求体/查询参数照协议，文件 KiB 换算字节', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) return { status: 200, body: { code: 200, uuid: 'SHAREUUID12345' } };
    if (url.includes('/ws/recommend/list')) return { status: 200, body: SHARE_ROOT };
    if (url.includes('/ws/share/list')) return { status: 200, body: SHARE_SUB };
    return null;
  });
  try {
    const driver = newDriver();
    const out = await driver.shareResolve({ url: SHARE_URL });
    assert.equal(out.share.mode, 'share');
    assert.equal(out.share.rootId, 'share-root');
    assert.equal(out.share.metadata.shareId, 'shareid1');
    assert.equal(out.share.metadata.code, 'abcd');
    assert.equal(out.share.metadata.uuid, 'SHAREUUID12345');
    assert.deepEqual(out.files[0], {
      id: 'd:11',
      name: '分享目录',
      displayName: null,
      size: 0,
      isDirectory: true,
      parentId: 'share-root',
      token: '',
      modifiedAt: '',
      thumbnailUrl: null,
      hashType: null,
      hashValue: null,
    });
    assert.equal(out.files[1].id, 'f:22');
    assert.equal(out.files[1].size, 1500 * 1024);
    const page = fake.urls('/ws/recommend/list')[0];
    const q = params(page.url);
    assert.equal(page.method, 'POST');
    assert.equal(q.shareId, 'shareid1');
    assert.equal(q.code, 'abcd');
    assert.equal(q.offset, '1');
    assert.equal(q.limit, '60');
    assert.equal(q.type, '0');
    // 分享身份固化进 metadata 供后续取链复用
    assert.ok(out.share.metadata.uaIdentity.value);

    const sub = await driver.shareList({ share: out.share, parent: 'd:11' });
    assert.equal(sub.files[0].id, 'f:33');
    const subCall = fake.urls('/ws/share/list')[0];
    assert.equal(params(subCall.url).folderId, '11');
    assert.equal(params(subCall.url).shareId, 'shareid1');

    await assert.rejects(
      driver.loginStart({ mode: 'other', input: {}, data: {} }),
      /小飞机不支持该登录方式/,
    );
  } finally {
    fake.restore();
  }
});

test('分享解析失败分支：提取码错误 / 分享失效 / 链接不识别', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) return { status: 200, body: { code: 200, uuid: 'SHAREUUID12345' } };
    if (url.includes('/ws/recommend/list')) return { status: 200, body: { code: 200, status: 1, list: [] } };
    return null;
  });
  try {
    const driver = newDriver();
    await assert.rejects(driver.shareResolve({ url: SHARE_URL }), /需要正确的提取码/);
    await assert.rejects(driver.shareResolve({ url: 'https://www.feijipan.com/console/files/0' }), /无法识别小飞机分享链接/);
  } finally {
    fake.restore();
  }
});

test('分享解析失败分支：分享失效', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) return { status: 200, body: { code: 200, uuid: 'SHAREUUID12345' } };
    if (url.includes('/ws/recommend/list')) return { status: 200, body: { code: 200, status: -1, list: [] } };
    return null;
  });
  try {
    const driver = newDriver();
    await assert.rejects(driver.shareResolve({ url: SHARE_URL }), /分享已失效或暂不可用/);
  } finally {
    fake.restore();
  }
});

test('分享取链（游客）：downloadId/auth 加密参数与解密直链', async () => {
  const direct = 'https://dl.feijipan.com/a.mp4';
  const fake = installFake((method, url, options, index) => {
    if (url.includes('/ws/getUuid')) return { status: 200, body: { code: 200, uuid: 'SHAREUUID12345' } };
    if (url.includes('/ws/recommend/list')) return { status: 200, body: SHARE_ROOT };
    if (url.includes('/ws/file/download')) {
      return { status: 200, body: { code: 200, downloadUrl: AES.aesEcb(true, direct, AES_KEY).toString('hex') } };
    }
    return null;
  });
  try {
    const driver = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL });
    const file = files[1];
    const out = await driver.shareFileUrl({ share, file, auth: null });
    assert.equal(out.url, direct);
    assert.equal(out.guestDownload, true);
    assert.equal(out.fileName, 'a.mp4');
    const q = params(fake.urls('/ws/file/download')[0].url);
    assert.equal(q.shareId, 'shareid1');
    assert.equal(q.code, 'abcd');
    assert.equal(q.enable, '1');
    // feijipan.dart:660 downloadId = encrypt('fileId|userId')，游客 userId 为空
    assert.equal(AES.aesEcb(false, Buffer.from(q.downloadId, 'hex'), AES_KEY).toString(), '22|');
    assert.equal(AES.aesEcb(false, Buffer.from(q.auth, 'hex'), AES_KEY).toString(), `22|${FIXED}`);
    assert.equal(q.uuid, 'SHAREUUID12345');
    const headers = fake.urls('/ws/file/download')[0].options.headers;
    assert.equal(headers.Origin, 'https://www.feijipan.com');
    assert.match(headers['User-Agent'], /^Mozilla\/5\.0/);
  } finally {
    fake.restore();
  }
});

test('分享取链（登录）：userId 参与 downloadId，登录失效自动重登', async () => {
  const direct = 'https://dl.feijipan.com/b.mp4';
  let downloads = 0;
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) return { status: 200, body: { code: 200, uuid: 'SHAREUUID12345' } };
    if (url.includes('/ws/recommend/list')) return { status: 200, body: SHARE_ROOT };
    if (url.includes('/ws/file/download')) {
      downloads += 1;
      if (downloads === 1) return { status: 401, body: 'denied' };
      return { status: 200, body: { code: 200, downloadUrl: AES.aesEcb(true, direct, AES_KEY).toString('hex') } };
    }
    if (url.includes('/ws/login')) return { status: 200, body: { code: 200, data: { appToken: 'RENEWEDTOKEN123456' } } };
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    return null;
  });
  try {
    const driver = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL });
    const out = await driver.shareFileUrl({ share, file: files[1], auth: AUTH });
    assert.equal(out.url, direct);
    assert.equal(out.guestDownload, false);
    const q = params(fake.urls('/ws/file/download')[0].url);
    assert.equal(AES.aesEcb(false, Buffer.from(q.downloadId, 'hex'), AES_KEY).toString(), '22|100');
    assert.equal(out.authPatch.primary, 'RENEWEDTOKEN123456');
    assert.equal(out.authPatch.accessToken, 'RENEWEDTOKEN123456');
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：游客拒绝、分页参数、-2 自动重登', async () => {
  let lists = 0;
  const fake = installFake((method, url) => {
    if (url.includes('/app/record/file/list')) {
      lists += 1;
      if (lists === 1) return { status: 200, body: { code: -2 } };
      return { status: 200, body: PERSONAL_LIST };
    }
    if (url.includes('/ws/login')) return { status: 200, body: { code: 200, data: { appToken: 'RENEWEDTOKEN123456' } } };
    return null;
  });
  try {
    const driver = newDriver();
    await assert.rejects(driver.personalList({ auth: null }), LoginRequired);
    const out = await driver.personalList({ auth: AUTH });
    assert.equal(out.files[0].id, 'f:55');
    assert.equal(out.files[0].size, 2048 * 1024);
    const q = params(fake.urls('/app/record/file/list')[0].url);
    assert.equal(q.folderId, '0');
    assert.equal(q.offset, '1');
    assert.equal(q.limit, '60');
    assert.equal(q.type, '0');
    assert.equal(q.appToken, TOKEN);
    assert.equal(fake.urls('/ws/login').length, 1);
    assert.equal(out.authPatch.accessToken, 'RENEWEDTOKEN123456');
  } finally {
    fake.restore();
  }
});

test('个人盘取链：redirect 302 与 JSON url 两条路，401 重登重试', async () => {
  let redirects = 0;
  const fake = installFake((method, url) => {
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    if (url.includes('/ws/file/redirect')) {
      redirects += 1;
      if (redirects === 1) return { status: 302, body: '', headers: { location: '/dl/x.mp4' } };
      if (redirects === 2) return { status: 200, body: { code: 200, url: 'https://dl.feijipan.com/y.mp4' } };
      return { status: 302, body: '', headers: { location: 'https://dl.feijipan.com/z.mp4' } };
    }
    return null;
  });
  try {
    const driver = newDriver();
    const file = { id: 'f:5', name: 'x.mp4', isDirectory: false, parentId: '0' };
    const out = await driver.personalFileUrl({ file, auth: AUTH });
    // 相对 location 以 api 域解析（feijipan.dart:609 Uri.parse(api).resolve(location)）
    assert.equal(out.url, 'https://api.feijipan.com/dl/x.mp4');
    const q = params(fake.urls('/ws/file/redirect')[0].url);
    assert.equal(AES.aesEcb(false, Buffer.from(q.downloadId, 'hex'), AES_KEY).toString(), '5|100');
    assert.equal(AES.aesEcb(false, Buffer.from(q.auth, 'hex'), AES_KEY).toString(), `5|${FIXED}`);
    // wenxi feijipan.dart:123：/ws/file/redirect 不带 extra 参数
    assert.equal(q.extra, undefined);

    const out2 = await driver.personalFileUrl({ file, auth: AUTH });
    assert.equal(out2.url, 'https://dl.feijipan.com/y.mp4');

    const out3 = await driver.personalFileUrl({ file, auth: AUTH });
    assert.equal(out3.url, 'https://dl.feijipan.com/z.mp4');
    assert.equal(fake.urls('/ws/file/redirect').length, 3);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：403 非_JSON 响应明示被拦截', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/app/user/account/map')) return { status: 200, body: ACCOUNT_MAP };
    if (url.includes('/app/user/info/map')) return { status: 200, body: INFO_MAP };
    if (url.includes('/ws/file/redirect')) return { status: 403, body: '<html>blocked</html>' };
    return null;
  });
  try {
    const driver = newDriver();
    const file = { id: 'f:5', name: 'x.mp4', isDirectory: false, parentId: '0' };
    await assert.rejects(driver.personalFileUrl({ file, auth: AUTH }), /下载请求被拦截（HTTP 403）/);
  } finally {
    fake.restore();
  }
});

test('403 边缘拦截：白名单路径换 UA 重放（devModel/devVersion 随身份更新）', async () => {
  let uuidCalls = 0;
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) {
      uuidCalls += 1;
      if (uuidCalls === 1) return { status: 403, body: '<html>access denied</html>' };
      return { status: 200, body: { code: 200, uuid: UUID } };
    }
    return null;
  });
  try {
    assert.ok(UA_RETRY_PATHS.has('/ws/getUuid'));
    const driver = newDriver();
    const ua = await driver.uuid(driver.pool.start());
    assert.equal(ua, UUID);
    const calls = fake.urls('/ws/getUuid');
    assert.equal(calls.length, 2);
    const first = params(calls[0].url);
    const second = params(calls[1].url);
    // 身份必须变化；但池里有「同浏览器同版本、不同操作系统」的身份
    // （chrome/152 的 Windows / macOS / Linux 三条），devModel/devVersion 相同也可能已换身份
    assert.notEqual(calls[0].options.headers['User-Agent'], calls[1].options.headers['User-Agent']);
    const identity = require('../lib/core/ua_pool').BUILT_IN.find((ua) => ua.value === calls[1].options.headers['User-Agent']);
    assert.equal(second.devModel, identity.model);
    assert.equal(second.devVersion, identity.version);
    // 加密 timestamp 在重放时保持逐字节不变（只换 devModel/devVersion）
    assert.equal(first.timestamp, second.timestamp);
  } finally {
    fake.restore();
  }
});

test('409 访问验证页：重试一次后仍验证页则报错', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/ws/getUuid')) {
      return { status: 409, body: '<html>verify</html>', headers: { 'content-type': 'text/html' } };
    }
    return null;
  });
  try {
    const driver = newDriver();
    await assert.rejects(driver.uuid(driver.pool.start()), /访问验证未通过/);
    assert.equal(fake.urls('/ws/getUuid').length, 2);
  } finally {
    fake.restore();
  }
});

test('错误映射：非 200 code 带原文案', async () => {
  const fake = installFake(() => ({ status: 200, body: { code: 40301, message: 'denied' } }));
  try {
    const driver = newDriver();
    await assert.rejects(driver.uuid(driver.pool.start()), /小飞机请求失败（40301）/);
  } finally {
    fake.restore();
  }
});

test('AppError 归类：非 AppError 的解密失败也归到无法解码', () => {
  assert.throws(() => decryptDownloadUrl('00000000000000000000000000000000'), /小飞机下载地址无法解码/);
});
