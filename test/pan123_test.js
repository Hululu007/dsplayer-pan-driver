'use strict';
// 123 云盘驱动离线用例。响应样本按 wenxi 读取字段的方式反推，不触网。
// 锚点：lib/data/providers/pan123.dart（连接器）、lib/domain/auth.dart:354-356/433-443/470-474/507/891-897
// （pan123 凭据与网页登录目标）、lib/data/resource_link_probe.dart:439-464（_pan123 探针）。

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { Pan123Driver, Pan123RateLimited, isPan123Host } = require('../lib/drivers/pan123');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { installFake, json } = require('./helpers');

const FIXED = 1_700_000_000_000;
const b64url = (s) => Buffer.from(s).toString('base64url');
const JWT = `${b64url('{"alg":"HS256"}')}.${b64url('{"exp":1790000000,"uid":9}')}.sig`;
const JWT_STALE = `${b64url('{"alg":"HS256"}')}.${b64url('{"exp":1700000000}')}.sig`;
const AUTH_WEB = { primary: JWT, accessToken: JWT, authType: 'webToken' };
const AUTH_PWD = { primary: '13800138000', secondary: 'pw123456', accessToken: JWT, authType: 'password' };
const MD5 = '5d41402abc4b2a76b9719d911017c592';
const FILE = {
  FileId: '101',
  FileName: 'a.mp4',
  Size: 100,
  Type: 0,
  ParentFileId: '0',
  Etag: MD5,
  S3KeyFlag: 'node1-flag-0001',
  StorageNode: 'us-cs',
  UpdateAt: '2024-01-01 10:00:00',
};
const USER_INFO = { code: 0, data: { Nickname: '测试用户', SpaceUsed: '123', SpacePermanent: '1024', SpaceTemp: '0', UID: 'u9' } }; // wenxi pan123.dart:518-537
const SHARE_GET = { code: 0, data: { Expired: false, HasPwd: false, InfoList: [FILE], Next: '-1' } }; // wenxi pan123.dart:595-620
const DOWNLOAD_URL = Buffer.from('https://dl.123pan.cn/file?x=1').toString('base64');

const newDriver = (overrides = {}) => {
  const staged = [];
  const driver = new Pan123Driver({
    now: () => FIXED,
    stageCleanup: (c) => {
      staged.push(c);
      return `tok${staged.length}`;
    },
    runCleanup: async () => undefined,
    taskDelayMs: 0,
    listDelayMs: 0,
    retryDelaysMs: [0, 0, 0],
    ...overrides,
  });
  return { driver, staged };
};

/** 公共路由：账号 / 分享 / 个人列表 / 取直链。 */
function routes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.startsWith('https://yun.123pan.cn/b/api/user/info')) return json(200, USER_INFO);
    if (url.includes('/b/api/share/get')) return json(200, SHARE_GET);
    if (url.includes('/b/api/file/list/new')) return json(200, { code: 0, data: { InfoList: [FILE], Next: '-1' } });
    if (url.includes('/api/file/download_info')) return json(200, { code: 0, data: { DownloadUrl: DOWNLOAD_URL } });
    return null;
  };
}

test('meta：驱动 id 为 123（文件名 pan123）', () => {
  const { driver } = newDriver();
  const meta = driver.meta();
  assert.equal(meta.id, '123');
  assert.equal(meta.label, '123网盘');
  assert.deepEqual(meta.loginModes, ['web', 'password', 'token']);
  assert.equal(meta.supportsShare, true);
  assert.equal(meta.probeable, true);
});

test('shareId：/s/、/123pan/、?sk= 与域名族', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://www.123pan.com/s/AbCdEf12'), 'AbCdEf12');
  assert.equal(driver.shareId('https://www.123pan.cn/s/xyz_-9'), 'xyz_-9');
  assert.equal(driver.shareId('https://www.123pan.com/123pan/AbC123?s=1'), 'AbC123');
  assert.equal(driver.shareId('https://www.123pan.com/#/s?sk=QWERTY12'), 'QWERTY12');
  assert.equal(driver.shareId('https://www.123865.com/s/zzz99988'), 'zzz99988');
  assert.equal(driver.shareId('https://pan.baidu.com/s/abc123'), null);
  assert.equal(isPan123Host('yun.123pan.cn'), true);
  assert.equal(isPan123Host('www.123pan.com'), true);
  assert.equal(isPan123Host('pan.baidu.com'), false);
});

test('plausible / normalize：剥 Bearer 与引号，拒绝 null', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible('TOKENTOKENTOKEN01'), true);
  assert.equal(driver.plausible('null'), false);
  assert.equal(driver.plausible(''), false);
  assert.equal(driver.normalize('Bearer TOKENTOKENTOKEN01'), 'TOKENTOKENTOKEN01');
  assert.equal(driver.normalize('"TOKENTOKENTOKEN01"'), 'TOKENTOKENTOKEN01');
  assert.throws(() => driver.normalize('null'), /请粘贴网页登录后的 authorToken/); // wenxi auth.dart:507
  const candidate = driver.candidate('TOKENTOKENTOKEN01');
  assert.deepEqual(candidate, { primary: 'TOKENTOKENTOKEN01', accessToken: 'TOKENTOKENTOKEN01', authType: 'webToken' }); // wenxi auth.dart:470-474
});

test('probe：签名头逐字段 + 容量', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH_WEB } });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '测试用户', used: 123, total: 1024 });
    const info = fake.urls('/b/api/user/info')[0];
    const headers = info.options.headers;
    assert.equal(headers.authorization, `Bearer ${JWT}`);
    assert.equal(headers.platform, 'web');
    assert.equal(headers['app-version'], '3');
    assert.ok(headers.loginuuid);
    // Chrome/127 属普通浏览器 UA，经 CloudBrowserUa 换池身份（wenxi cloud_browser_ua.dart）
    assert.notEqual(headers['User-Agent'].includes('Chrome/127.0.0.0'), true);
    // auth-key/auth-value：wenxi pan123.dart:120-143 makeSign
    const [seconds, nonce, digest] = headers['auth-value'].split('-');
    assert.ok(/^\d+$/.test(seconds) && /^\d+$/.test(nonce) && /^[0-9a-f]+$/.test(digest));
    const { crc32 } = require('../lib/core/crypto');
    assert.equal(digest, crc32(`${seconds}|${nonce}|/b/api/user/info|web|3|${headers['auth-key']}`).toString(16));
    // makeSign 的确定性：1700000000s + 16h 偏移 → 202311151413 → 'eaefdddhdgdf'（wenxi pan123.dart:127-137）
    assert.deepEqual(Pan123Driver.makeSign('/x', { epochSeconds: 1700000000, random: 12345 }), ['f2ac3dd', `1700000000-12345-${crc32('1700000000|12345|/x|web|3|f2ac3dd').toString(16)}`]);
    assert.ok(out.authPatch.loginUuid); // wenxi vault secret pan123.login_uuid → 凭据字段
  } finally {
    fake.restore();
  }
});

test('probe：响应码 401/20101 判定登录失效', async () => {
  for (const code of [401, 20101]) {
    const fake = installFake(routes(() => json(200, { code, message: 'nope' })));
    try {
      const { driver } = newDriver();
      await assert.rejects(driver.probe({ auth: { ...AUTH_WEB } }), LoginRequired);
    } finally {
      fake.restore();
    }
  }
});

test('probe：HTTP 401 / 429 / 5xx 的响应级处理', async () => {
  const fake = installFake(routes((m, url) => {
    if (url.includes('/b/api/user/info')) return { status: 401, body: {} };
    return null;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.probe({ auth: { ...AUTH_WEB } }), LoginRequired);
  } finally {
    fake.restore();
  }

  const limited = installFake(routes((m, url) => {
    if (url.includes('/b/api/user/info')) return { status: 429, body: {}, headers: { 'retry-after': ['3'] } };
    return null;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.probe({ auth: { ...AUTH_WEB } }), (e) => e instanceof Pan123RateLimited && e.status === 429);
  } finally {
    limited.restore();
  }
});

test('登录：账号密码 → JWT → 账号校验', async () => {
  const fake = installFake(routes((m, url) => {
    if (url.startsWith('https://user.123pan.cn/api/user/sign_in')) {
      return json(200, { code: 200, data: { token: JWT } }); // wenxi pan123.dart:402-454
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'password', input: { username: '13800138000', password: 'pw123456' }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.username, '13800138000');
    assert.equal(done.credentials.secondary, 'pw123456');
    assert.equal(done.credentials.authType, 'password');
    assert.equal(done.credentials.accessToken, JWT);
    assert.equal(done.account.name, '测试用户');
    const signIn = fake.urls('/api/user/sign_in')[0];
    assert.deepEqual(JSON.parse(signIn.options.body), { passport: '13800138000', password: 'pw123456', remember: false });
    assert.equal(signIn.options.headers.platform, 'web');
    assert.equal(signIn.options.headers['app-version'], '132');
    assert.equal(signIn.options.headers.Origin, 'https://user.123pan.cn');
    assert.ok(signIn.options.headers.loginuuid);
  } finally {
    fake.restore();
  }
});

test('登录：失败文案映射（限频 / 安全验证 / 账号不可登录）', async () => {
  const cases = [
    [{ code: 429, message: '操作频繁' }, /123 登录请求过于频繁/],
    [{ code: 400, message: '请完成滑块验证' }, /123 要求额外安全验证，请切换网页登录完成验证/],
    [{ code: 400, message: '账号已封禁' }, /123 账号暂时不可登录/],
    [{ code: 400, message: '密码不对' }, /123 登录失败，请检查账号和密码后重试/],
  ];
  for (const [body, expected] of cases) {
    const fake = installFake(routes((m, url) => {
      if (url.startsWith('https://user.123pan.cn/api/user/sign_in')) return json(200, body);
      return undefined;
    }));
    try {
      const { driver } = newDriver();
      await assert.rejects(
        driver.loginStart({ mode: 'password', input: { username: 'u', password: 'p' }, data: {} }),
        expected,
      );
    } finally {
      fake.restore();
    }
  }
});

test('自动重登：临期令牌先续再请求；二次失败置 autoLoginBlocked', async () => {
  let signIns = 0;
  const fake = installFake(routes((m, url) => {
    if (url.startsWith('https://user.123pan.cn/api/user/sign_in')) {
      signIns += 1;
      return json(200, { code: 200, data: { token: `${b64url('{"alg":"HS256"}')}.${b64url('{"exp":1790000001}')}.s${signIns}g` } });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const stale = { ...AUTH_PWD, accessToken: JWT_STALE, authType: 'password', primary: '13800138000', secondary: 'pw123456' };
    const out = await driver.probe({ auth: stale });
    assert.equal(out.ok, true);
    assert.equal(signIns, 1);
    assert.ok(out.authPatch.accessToken);
    assert.equal(out.authPatch.userId, 'u9');
  } finally {
    fake.restore();
  }

  // 请求被拒 → 重登一次 → 仍被拒 → autoLoginBlocked
  signIns = 0;
  let userCalls = 0;
  const failing = installFake(routes((m, url) => {
    if (url.startsWith('https://user.123pan.cn/api/user/sign_in')) {
      signIns += 1;
      return json(200, { code: 200, data: { token: JWT } });
    }
    if (url.includes('/b/api/user/info')) {
      userCalls += 1;
      return json(200, { code: 20101 });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const stale = { ...AUTH_PWD, accessToken: JWT_STALE, authType: 'password' };
    await assert.rejects(driver.probe({ auth: stale }), (e) => e instanceof LoginRequired && /123 自动登录失败/.test(e.message));
    assert.equal(signIns, 1);
    assert.equal(userCalls, 1); // 临期续期内的 user/info 即失败 → 重登不再重放查询
  } finally {
    failing.restore();
  }
});

test('自动重登：无密码凭据被拒 → 直接判定重新登录', async () => {
  const fake = installFake(routes(() => json(200, { code: 20101 })));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.probe({ auth: { ...AUTH_WEB } }), (e) => e instanceof LoginRequired && /123 登录已失效/.test(e.message));
  } finally {
    fake.restore();
  }
});

test('分享解析：GET share/get，UA 为 dart:io', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://www.123pan.com/s/AbCdEf12', password: '8888', auth: null });
    assert.equal(out.share.title, 'a.mp4');
    assert.equal(out.share.rootId, '0');
    assert.equal(out.share.metadata.shareKey, 'AbCdEf12');
    assert.equal(out.share.metadata.passcode, '8888');
    const share = fake.urls('/b/api/share/get')[0];
    assert.equal(share.method, 'GET');
    const q = new URL(share.url).searchParams;
    assert.deepEqual(
      [...q.entries()],
      Object.entries({ limit: '100', next: '0', orderBy: 'file_name', orderDirection: 'asc', shareKey: 'AbCdEf12', ParentFileId: '0', Page: '1', SharePwd: '8888' }),
    ); // wenxi pan123.dart:604-614
    assert.equal(share.options.headers['User-Agent'], 'Dart/3.12 (dart:io)');
    assert.deepEqual(out.files[0], {
      id: '101',
      name: 'a.mp4',
      displayName: null,
      size: 100,
      isDirectory: false,
      parentId: '0',
      token: JSON.stringify({ s3: 'node1-flag-0001', etag: MD5, storage: 'us-cs' }),
      modifiedAt: '2024-01-01 10:00:00',
      thumbnailUrl: '',
      hashType: 'md5',
      hashValue: MD5,
    });
  } finally {
    fake.restore();
  }
});

test('分享解析：Expired 与需要提取码', async () => {
  const expired = installFake(routes(() => json(200, { code: 0, data: { Expired: true } })));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://www.123pan.com/s/AbCdEf12', password: '', auth: null }), /123 分享已失效/);
  } finally {
    expired.restore();
  }
  const badCode = installFake(routes(() => json(200, { code: 20103, message: '分享密码错误' })));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: 'https://www.123pan.com/s/AbCdEf12', password: 'xx', auth: null }), /分享密码错误/);
  } finally {
    badCode.restore();
  }
});

test('个人盘列表：query 逐字段 + next 游标翻页', async () => {
  const fake = installFake(routes((m, url, options, index) => {
    if (url.includes('/b/api/file/list/new')) {
      if (index === 2) return json(200, { code: 0, data: { InfoList: [{ ...FILE, FileId: '102' }], Next: '-1' } });
      return json(200, { code: 0, data: { InfoList: [FILE], Next: '100' } });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: '0', auth: { ...AUTH_WEB } });
    assert.deepEqual(out.files.map((f) => f.id), ['101', '102']);
    const pages = fake.urls('/b/api/file/list/new');
    const q1 = new URL(pages[0].url).searchParams;
    assert.deepEqual(
      [...q1.entries()],
      Object.entries({
        driveId: '0',
        limit: '100',
        next: '0',
        orderBy: 'update_time',
        orderDirection: 'desc',
        parentFileId: '0',
        trashed: 'false',
        SearchData: '',
        Page: '1',
        OnlyLookAbnormalFile: '0',
        event: 'homeListFile',
        operateType: '1',
        inDirectSpace: 'false',
      }),
    ); // wenxi pan123.dart:743-757
    assert.equal(new URL(pages[1].url).searchParams.get('next'), '100');
    assert.equal(pages[0].options.headers['auth-key'], pages[1].options.headers['auth-key'] === undefined ? undefined : pages[1].options.headers['auth-key']);
    assert.ok(pages[0].options.headers['auth-value']);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：download_info 请求体 + 逐字段签名 + base64 解码直链', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const { files } = await driver.personalList({ parent: '0', auth: { ...AUTH_WEB } });
    const out = await driver.personalFileUrl({ file: files[0], auth: { ...AUTH_WEB } });
    const info = fake.urls('/api/file/download_info')[0];
    assert.equal(info.url, 'https://yun.123pan.cn/api/file/download_info'); // wenxi pan123.dart:1237
    const body = JSON.parse(info.options.body);
    assert.deepEqual(body, { driveId: 0, type: 0, etag: MD5, fileId: 101, s3keyFlag: 'node1-flag-0001', fileName: 'a.mp4', size: 100 });
    const path = '/api/file/download_info';
    const [seconds, nonce, digest] = info.options.headers['auth-value'].split('-');
    const { crc32 } = require('../lib/core/crypto');
    assert.equal(digest, crc32(`${seconds}|${nonce}|${path}|web|3|${info.options.headers['auth-key']}`).toString(16));
    assert.equal(out.url, 'https://dl.123pan.cn/file?x=1');
    assert.equal(out.expectedSize, 100);
    assert.equal(out.checksumType, 'md5');
    assert.equal(out.checksumValue, MD5);
    assert.deepEqual(out.headers, { Referer: 'https://yun.123pan.cn/', 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36' });
  } finally {
    fake.restore();
  }
});

test('分享取链：临时目录 → copy/save → 轮询 → 等可见 → 取直链', async () => {
  const fake = installFake(routes((m, url, options, index) => {
    if (url.includes('mshare.123pan.cn/b/api/restful/goapi/v1/file/copy/save/get')) {
      return json(200, { code: 0, data: { state: 'success', status: 2, finished: true } }); // wenxi pan123.dart:1412-1459
    }
    if (url.includes('/b/api/restful/goapi/v1/file/copy/save')) {
      return json(200, { code: 0, data: { taskID: 'T1' } });
    }
    if (url.includes('/b/api/file/upload_request')) {
      return json(200, { code: 0, data: { Info: { FileId: '888' } } }); // wenxi pan123.dart:895-921
    }
    if (url.includes('/b/api/file/list/new')) {
      return json(200, { code: 0, data: { InfoList: [{ ...FILE, FileId: '102', ParentFileId: '888' }], Next: '-1' } });
    }
    if (url.includes('/api/file/download_info')) {
      return json(200, { code: 0, data: { DownloadUrl: DOWNLOAD_URL } });
    }
    return undefined;
  }));
  try {
    const { driver, staged } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://www.123pan.com/s/AbCdEf12', password: '8888', auth: null });
    const out = await driver.shareFileUrl({ share, file: files[0], auth: { ...AUTH_PWD } });
    // 建临时目录
    const upload = fake.urls('/b/api/file/upload_request')[0];
    assert.deepEqual(JSON.parse(upload.options.body), {
      driveId: 0,
      parentFileId: 0,
      fileName: staged[0].args.name,
      size: 0,
      type: 1,
      etag: '',
      duplicate: 1,
      NotReuse: true,
      RequestSource: null,
    });
    assert.match(staged[0].args.name, /^DsPlayer临时转存_[0-9a-f-]{36}$/);
    assert.equal(staged[0].drive, 'pan123');
    // copy/save：节点来自 S3KeyFlag 前缀，头组无 auth-key（wenxi pan123.dart:1366-1404）
    const copy = fake.urls('/b/api/restful/goapi/v1/file/copy/save').filter((c) => !c.url.includes('/get'))[0];
    assert.match(copy.url, /^https:\/\/node1\.mshare\.123pan\.cn\//);
    const copyBody = JSON.parse(copy.options.body);
    assert.equal(copyBody.shareKey, 'AbCdEf12');
    assert.equal(copyBody.sharePwd, '8888');
    assert.deepEqual(copyBody.fileList[0], {
      fileID: 101,
      fileId: 101,
      size: 100,
      etag: MD5,
      type: 0,
      parentFileID: 888,
      parentFileId: 888,
      fileName: 'a.mp4',
      driveID: 0,
      driveId: 0,
      s3keyFlag: 'node1-flag-0001',
      S3KeyFlag: 'node1-flag-0001',
      StorageNode: 'us-cs',
    });
    assert.equal(copy.options.headers.Authorization, `Bearer ${JWT}`);
    assert.ok(copy.options.headers.LoginUuid);
    assert.equal(copy.options.headers['User-Agent'], 'Dart/3.12 (dart:io)');
    assert.equal(copy.options.headers['auth-key'], undefined);
    // 轮询与取链
    assert.ok(fake.urls('/copy/save/get')[0]);
    const info = fake.urls('/api/file/download_info')[0];
    assert.equal(JSON.parse(info.options.body).fileId, 102); // 转存后的新文件
    assert.equal(out.url, 'https://dl.123pan.cn/file?x=1');
    assert.equal(out.fileName, 'a.mp4');
    assert.equal(out.cleanupToken, 'tok1');
    assert.ok(out.authPatch.loginUuid);
  } finally {
    fake.restore();
  }
});

test('分享取链：转存失败 → 立即清理临时目录', async () => {
  const fake = installFake(routes((m, url) => {
    if (url.includes('/b/api/restful/goapi/v1/file/copy/save')) return json(200, { code: 1, message: '转存失败' });
    if (url.includes('/b/api/file/upload_request')) return json(200, { code: 0, data: { Info: { FileId: '888' } } });
    return undefined;
  }));
  try {
    const { driver, staged } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://www.123pan.com/s/AbCdEf12', password: '', auth: null });
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: { ...AUTH_PWD } }), /转存失败/);
    assert.equal(staged.length, 1);
    const trash = fake.urls('/b/api/file/trash')[0];
    const body = JSON.parse(trash.options.body);
    assert.equal(body.event, 'intoRecycle'); // wenxi pan123.dart:1326-1351
    assert.equal(body.fileTrashInfoList[0].FileId, 888);
    assert.equal(body.fileTrashInfoList[0].Type, 1);
  } finally {
    fake.restore();
  }
});

test('列表限频：429 后按退避重试并拉长间隔', async () => {
  let calls = 0;
  const fake = installFake(routes((m, url) => {
    if (url.includes('/b/api/share/get')) {
      calls += 1;
      return calls === 1 ? { status: 429, body: {}, headers: { 'retry-after': ['0'] } } : json(200, SHARE_GET);
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://www.123pan.com/s/AbCdEf12', password: '', auth: null });
    assert.equal(out.share.metadata.shareKey, 'AbCdEf12');
    assert.equal(calls, 2);
    assert.equal(driver._listingInterval, 1000); // wenxi pan123.dart:638-641：命中 429 后间隔抬到 1s
  } finally {
    fake.restore();
  }
});

test('check：有效 / 失效 / 需码 / 不识别', async () => {
  const ok = installFake(routes());
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://www.123pan.com/s/AbCdEf12' } }), 'ok');
  } finally {
    ok.restore();
  }

  const bad = installFake(routes(() => json(200, { code: 0, data: { Expired: true, InfoList: [] } })));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://www.123pan.com/s/AbCdEf12' } }), 'bad'); // wenxi probe:459
  } finally {
    bad.restore();
  }

  const locked = installFake(routes(() => json(200, { code: 0, data: { Expired: false, HasPwd: true, InfoList: [FILE] } })));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://www.123pan.com/s/AbCdEf12' } }), 'locked'); // wenxi probe:460-462
    assert.equal(await driver.check({ item: { url: 'https://www.123pan.com/s/AbCdEf12', password: '8888' } }), 'ok');
  } finally {
    locked.restore();
  }

  const { driver } = newDriver();
  assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/x' } }), 'unsupported');
});

test('check：探针请求带 dart UA 且 limit=1', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    await driver.check({ item: { url: 'https://www.123pan.com/s/AbCdEf12', password: '8888' } });
    const call = fake.urls('/b/api/share/get')[0];
    const q = new URL(call.url).searchParams;
    assert.equal(q.get('limit'), '1'); // wenxi probe:445
    assert.equal(q.get('ParentFileId'), '0');
    assert.equal(q.get('SharePwd'), '8888');
    assert.equal(call.options.headers['User-Agent'], 'Dart/3.12 (dart:io)'); // wenxi probe:454
  } finally {
    fake.restore();
  }
});

test('网页登录：读 authorToken → authenticate → done', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://yun.123pan.cn/'); // wenxi auth.dart:891-897
    assert.equal(step.web.capture, 'localStorage');
    assert.deepEqual(step.web.storageKeys, ['authorToken']);
    assert.match(step.web.userAgent, /Chrome\/127\.0\.0\.0/);
    const done = await driver.loginPoll({ input: { webResult: { storage: { authorToken: JWT } } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, JWT);
    assert.equal(done.credentials.authType, 'webToken');
    assert.equal(done.account.name, '测试用户');
    // webResult 缺失 → 重发 web step
    const again = await driver.loginPoll({ input: {}, data });
    assert.equal(again.kind, 'web');
  } finally {
    fake.restore();
  }
});

test('直填 token 与坏凭据', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'token', input: { raw: JWT }, data: {} });
    assert.equal(done.kind, 'done');
    await assert.rejects(
      driver.loginStart({ mode: 'token', input: { raw: 'null' }, data: {} }),
      (e) => e instanceof AppError && /请粘贴网页登录后的 authorToken/.test(e.message),
    );
  } finally {
    fake.restore();
  }
});
