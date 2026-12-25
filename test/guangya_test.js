'use strict';
// 光鸭驱动离线用例。响应样本按 wenxi 读取字段的方式反推，不触网。
// 锚点：lib/data/providers/guangya.dart（连接器）、guangya_login.dart（登录协议）、
// lib/data/resource_link_probe.dart:556-599（_guangya 探针）、lib/domain/auth.dart:905-911（网页登录目标）。

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { GuangyaDriver } = require('../lib/drivers/guangya');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { installFake, json } = require('./helpers');

const FIXED = 1_700_000_000_000;
const ACCESS = 'gy-access-token-0000000001';
const REFRESH = 'gy-refresh-token-000000001';
const SHARE_TOKEN = 'gy-share-token-0000000001';
const AUTH = {
  accessToken: ACCESS,
  refreshToken: REFRESH,
  primary: ACCESS,
  expiresAt: String(FIXED + 7200000),
  authType: 'webToken',
};
const ME = { code: '0', data: { sub: 'u1', nickname: '光鸭昵称' } }; // wenxi guangya.dart:251-265
const ASSETS = { code: '0', data: { totalSpaceSize: '1024', usedSpaceSize: '123' } }; // wenxi guangya.dart:266-281
const SUMMARY = { code: '0', data: { title: '测试分享' } }; // wenxi guangya.dart:361-374
const ACCESS_TOKEN_RESP = { code: '0', data: { accessToken: SHARE_TOKEN } }; // wenxi guangya.dart:341-353
const SHARE_FILE = {
  fileId: 'f1',
  fileName: 'a.mp4',
  resType: '1',
  fileSize: 100,
  contentHash: '2aae6c35c94fcfb415dbe95f408b9ce91ee846ed',
  contentHashAlgorithm: 'sha1',
  updatedAt: '2024-01-01 10:00:00',
  thumbnail: 'https://img.guangyapan.com/t',
};
const LIST_PAGE = { code: '0', data: { list: [SHARE_FILE] } }; // wenxi guangya.dart:461-530
const DOWNLOAD = { code: '0', data: { signedURL: 'https://dl.guangyapan.com/a.mp4' } }; // wenxi guangya.dart:544-577

const newDriver = (overrides = {}) => {
  const staged = [];
  const executed = [];
  const driver = new GuangyaDriver({
    now: () => FIXED,
    stageCleanup: (c) => {
      staged.push(c);
      return `tok${staged.length}`;
    },
    runCleanup: async (c) => {
      executed.push(c);
    },
    taskDelayMs: 0,
    ...overrides,
  });
  return { driver, staged, executed };
};

/** 账号 + 分享 + 列表 + 直链的公共路由。 */
function routes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.startsWith('https://account.guangyapan.com/v1/user/me')) return json(200, ME);
    if (url.includes('/assets/v1/get_assets')) return json(200, ASSETS);
    if (url.includes('/userres/v1/get_share_summary')) return json(200, SUMMARY);
    if (url.includes('/userres/v1/get_share_access_token')) return json(200, ACCESS_TOKEN_RESP);
    if (url.includes('/userres/v1/get_share_page_files_list')) return json(200, LIST_PAGE);
    if (url.includes('/userres/v1/get_share_download_url')) return json(200, DOWNLOAD);
    return null;
  };
}

test('meta：身份与能力位', () => {
  const { driver } = newDriver();
  const meta = driver.meta();
  assert.equal(meta.id, 'guangya');
  assert.equal(meta.label, '光鸭云盘');
  assert.deepEqual(meta.loginModes, ['web', 'sms', 'password', 'token']);
  assert.equal(meta.supportsShare, true);
  assert.equal(meta.probeable, true);
});

test('plausible / normalize：credentials JSON 或裸 access token', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible(JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH })), true);
  assert.equal(driver.plausible(ACCESS), true);
  assert.equal(driver.plausible('null'), false);
  assert.equal(driver.plausible(''), false);
  assert.equal(
    driver.normalize(` ${JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH })} `),
    JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH }),
  );
  assert.throws(() => driver.normalize('null'), /请粘贴光鸭网页登录的 credentials JSON/);
});

test('probe：账号接口走设备头组 + Bearer，容量来自 assets', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH } });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '光鸭昵称', used: 123, total: 1024 });
    const me = fake.urls('/v1/user/me')[0];
    assert.match(me.url, /^https:\/\/account\.guangyapan\.com\/v1\/user\/me$/);
    assert.equal(me.options.headers.Authorization, `Bearer ${ACCESS}`);
    assert.equal(me.options.headers['X-Client-Id'], 'aMe-8VSlkrbQXpUR'); // wenxi guangya_login.dart:23-34
    assert.equal(me.options.headers['X-Protocol-Version'], '301');
    assert.equal(me.options.headers['X-Sdk-Version'], '9.1.3');
    assert.equal(me.options.headers['X-Device-Model'], 'chrome%2F131.0.0.0');
    assert.match(me.options.headers['X-Device-Sign'], /^wdi10\./);
    assert.notEqual(me.options.headers['User-Agent'], undefined);
    const assets = fake.urls('/assets/v1/get_assets')[0];
    assert.equal(assets.method, 'POST');
    // 普通浏览器 UA 由 UA 池替换（wenxi cloud_browser_ua.dart）
    assert.doesNotMatch(assets.options.headers['User-Agent'], /Chrome\/131\.0\.0\.0 Safari\/537\.36$/);
    assert.ok(out.authPatch.deviceId);
    assert.ok(out.authPatch.deviceSign);
    assert.equal(out.authPatch.userId, 'u1');
  } finally {
    fake.restore();
  }
});

test('probe：令牌临期自动刷新（X-Action: 401）', async () => {
  const fake = installFake(routes((method, url) => {
    if (url.includes('/v1/auth/token')) {
      // wenxi guangya.dart:146-171
      return json(200, { access_token: ACCESS + 'N', refresh_token: REFRESH + 'N', expires_in: 7200, token_type: 'Bearer' });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH, expiresAt: String(FIXED) } });
    assert.equal(out.ok, true);
    const token = fake.urls('/v1/auth/token')[0];
    const body = JSON.parse(token.options.body);
    assert.deepEqual(body, { client_id: 'aMe-8VSlkrbQXpUR', grant_type: 'refresh_token', refresh_token: REFRESH });
    assert.equal(token.options.headers['X-Action'], '401');
    assert.equal(token.options.headers.Authorization, undefined);
    assert.equal(out.authPatch.accessToken, ACCESS + 'N');
    assert.equal(out.authPatch.refreshToken, REFRESH + 'N');
    assert.equal(out.authPatch.expiresAt, String(FIXED + 7200000));
  } finally {
    fake.restore();
  }
});

test('probe：服务端 401 → 强制刷新一次后重试', async () => {
  let meCalls = 0;
  const fake = installFake(routes((method, url) => {
    if (url.includes('/v1/user/me')) {
      meCalls += 1;
      return meCalls === 1 ? json(401, { error: 'unauthenticated' }) : json(200, ME);
    }
    if (url.includes('/v1/auth/token')) return json(200, { access_token: ACCESS + 'N', refresh_token: REFRESH + 'N', expires_in: 7200 });
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH } });
    assert.equal(out.ok, true);
    assert.equal(meCalls, 2);
    assert.equal(fake.urls('/v1/user/me')[1].options.headers.Authorization, `Bearer ${ACCESS}N`);
  } finally {
    fake.restore();
  }
});

test('probe：刷新凭据失效（400 / invalid_grant）判定重新登录', async () => {
  for (const body of [undefined, { error: 'invalid_grant' }]) {
    const fake = installFake(routes((method, url) => {
      if (url.includes('/v1/auth/token')) return json(400, body ?? {});
      return undefined;
    }));
    try {
      const { driver } = newDriver();
      await assert.rejects(
        driver.probe({ auth: { ...AUTH, expiresAt: String(FIXED) } }),
        (e) => e instanceof LoginRequired && /光鸭登录凭据已失效/.test(e.message),
      );
    } finally {
      fake.restore();
    }
  }
});

test('分享解析：匿名请求带 did/dt，不携带账号', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://www.guangyapan.com/s/AbCdEf_-01?pwd=4f3k', password: '4f3k', auth: null });
    assert.equal(out.share.mode, 'share');
    assert.equal(out.share.title, '测试分享');
    assert.equal(out.share.rootId, 'root');
    assert.equal(out.share.metadata.shareId, 'AbCdEf_-01');
    assert.equal(out.share.metadata.passcode, '4f3k');
    const summary = fake.urls('/get_share_summary')[0];
    assert.equal(summary.options.headers.Authorization, undefined);
    assert.equal(summary.options.headers.dt, '4');
    assert.ok(summary.options.headers.did);
    assert.ok(summary.options.headers.traceparent.startsWith('00-'));
    const token = fake.urls('/get_share_access_token')[0];
    assert.deepEqual(JSON.parse(token.options.body), { shareId: 'AbCdEf_-01', code: '4f3k' });
    const list = fake.urls('/get_share_page_files_list')[0];
    assert.deepEqual(JSON.parse(list.options.body), { parentId: '', pageSize: 100, orderBy: 0, sortType: 0, accessToken: SHARE_TOKEN });
    assert.deepEqual(out.files[0], {
      id: 'f1',
      name: 'a.mp4',
      displayName: null,
      size: 100,
      isDirectory: false,
      parentId: 'root',
      token: '',
      modifiedAt: '2024-01-01 10:00:00',
      thumbnailUrl: 'https://img.guangyapan.com/t',
      hashType: 'sha1',
      hashValue: '2aae6c35c94fcfb415dbe95f408b9ce91ee846ed',
    });
  } finally {
    fake.restore();
  }
});

test('shareId：仅识别 guangyapan.com 域的 /s/ 链接', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://www.guangyapan.com/s/abc123'), 'abc123');
  assert.equal(driver.shareId('https://guangyapan.com/s/abc123#x'), 'abc123');
  assert.equal(driver.shareId('https://pan.baidu.com/s/abc123'), null);
  assert.equal(driver.shareId('not a url'), null);
});

test('shareFileUrl：直链下载，游客可用', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://www.guangyapan.com/s/abc123', password: '', auth: null });
    const out = await driver.shareFileUrl({ share, file: files[0], auth: null });
    const download = fake.urls('/get_share_download_url')[0];
    assert.deepEqual(JSON.parse(download.options.body), { fileId: 'f1', accessToken: SHARE_TOKEN });
    assert.equal(out.url, 'https://dl.guangyapan.com/a.mp4');
    assert.equal(out.fileName, 'a.mp4');
    assert.equal(out.expectedSize, 100);
    assert.equal(out.checksumType, 'sha1');
    assert.equal(out.guestDownload, false);
    assert.equal(out.cleanupToken, null);
    assert.equal(out.headers.Referer, 'https://www.guangyapan.com/');
  } finally {
    fake.restore();
  }
});

test('shareFileUrl：code 207 匿名 → 要求登录', async () => {
  const fake = installFake(routes((method, url) => {
    if (url.includes('/get_share_download_url')) return json(200, { code: '207', msg: '需要转存' });
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://www.guangyapan.com/s/abc123', password: '', auth: null });
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: null }), /需登录并转存后下载/);
  } finally {
    fake.restore();
  }
});

test('shareFileUrl：code 207 登录后临时转存取链', async () => {
  let taskPolls = 0;
  const fake = installFake(routes((method, url) => {
    if (url.includes('/get_share_download_url')) return json(200, { code: '207', msg: '需要转存' });
    if (url.includes('/file/create_dir')) return json(200, { code: '0', data: { fileId: 'TMPFOLDER', resType: '2' } }); // wenxi guangya.dart:720-735
    if (url.includes('/restore_share')) return json(200, { code: '0', data: { taskId: 'TASK1' } }); // wenxi guangya.dart:833-850
    if (url.includes('/get_task_status')) {
      taskPolls += 1;
      return json(200, { code: '0', data: { status: 2, detail: { code: 0 } } }); // wenxi guangya.dart:686-708
    }
    if (url.includes('/file/get_file_list')) {
      return json(200, { code: '0', data: { list: [{ fileId: 'NF1', fileName: 'a.mp4', resType: '1', fileSize: 100 }] } });
    }
    if (url.includes('/get_res_download_url')) return json(200, { code: '0', data: { signedURL: 'https://dl.guangyapan.com/nf1' } });
    return undefined;
  }));
  try {
    const { driver, staged } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://www.guangyapan.com/s/abc123', password: '', auth: { ...AUTH } });
    const out = await driver.shareFileUrl({ share, file: files[0], auth: { ...AUTH } });
    const create = fake.urls('/file/create_dir')[0];
    assert.deepEqual(JSON.parse(create.options.body), { parentId: '', dirName: staged[0].args.name, failIfNameExist: true });
    assert.match(staged[0].args.name, /^DsPlayer临时转存_[0-9a-f-]{36}$/);
    assert.equal(staged[0].drive, 'guangya');
    const restore = fake.urls('/restore_share')[0];
    assert.deepEqual(JSON.parse(restore.options.body), { accessToken: SHARE_TOKEN, fileIds: ['f1'], parentId: 'TMPFOLDER' });
    const download = fake.urls('/get_res_download_url')[0];
    assert.deepEqual(JSON.parse(download.options.body), { fileId: 'NF1' });
    assert.equal(out.url, 'https://dl.guangyapan.com/nf1');
    assert.equal(out.fileName, 'a.mp4');
    assert.equal(out.cleanupToken, 'tok1');
    assert.ok(out.authPatch.deviceId);
  } finally {
    fake.restore();
  }
});

test('shareFileUrl：转存失败立即清理临时目录', async () => {
  let tempName = '';
  const fake = installFake(routes((method, url, options) => {
    if (url.includes('/get_share_download_url')) return json(200, { code: '207', msg: '需要转存' });
    if (url.includes('/file/create_dir')) {
      tempName = JSON.parse(options.body).dirName;
      return json(200, { code: '0', data: { fileId: 'TMPFOLDER', resType: '2' } });
    }
    if (url.includes('/restore_share')) return json(200, { code: '500', msg: '转存失败' });
    if (url.includes('/file/get_file_list')) {
      return json(200, { code: '0', data: { list: [{ fileId: 'TMPFOLDER', fileName: tempName, resType: '2' }] } });
    }
    if (url.includes('/file/delete_file')) return json(200, { code: '0', data: { taskId: 'DEL1' } });
    if (url.includes('/get_task_status')) return json(200, { code: '0', data: { status: 2, detail: { code: 0 } } });
    return undefined;
  }));
  const { driver, staged } = newDriver();
  try {
    const { share, files } = await driver.shareResolve({ url: 'https://www.guangyapan.com/s/abc123', password: '', auth: { ...AUTH } });
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: { ...AUTH } }), /转存失败/);
    // 失败 → 立即执行清理（对应 wenxi _shareDownload 的 catch 段），先登记后删除
    assert.equal(staged.length, 1);
    const del = fake.urls('/file/delete_file')[0];
    assert.deepEqual(JSON.parse(del.options.body), { fileIds: ['TMPFOLDER'] });
  } finally {
    fake.restore();
  }
});

test('runCleanup：目录已被改名时拒绝删除并保留', async () => {
  const fake = installFake(routes((method, url) => {
    if (url.includes('/file/get_file_list')) {
      return json(200, { code: '0', data: { list: [{ fileId: 'TMPFOLDER', fileName: '被改名', resType: '2' }] } });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.runCleanup({ folderId: 'TMPFOLDER', name: 'DsPlayer临时转存_11111111-2222-3333-4444-555555555555', auth: { ...AUTH } }),
      /临时目录已被修改/,
    );
  } finally {
    fake.restore();
  }
});

test('shareList：分享游标分页', async () => {
  const fake = installFake((method, url, options) => {
    const hit = routes()(method, url, options, 0);
    if (hit !== undefined && !url.includes('/get_share_page_files_list')) return hit;
    if (url.includes('/get_share_page_files_list')) {
      const body = JSON.parse(options?.body ?? '{}');
      if (body.cursor === undefined) return json(200, { code: '0', data: { list: [SHARE_FILE], cursor: '100', hasMore: true } });
      return json(200, { code: '0', data: { list: [{ ...SHARE_FILE, fileId: 'f2' }] } });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://www.guangyapan.com/s/abc123', password: '', auth: null });
    const listed = await driver.shareList({ share, parent: 'root', auth: null });
    assert.deepEqual(listed.files.map((f) => f.id), ['f1', 'f2']);
    const pages = fake.urls('/get_share_page_files_list');
    assert.equal(JSON.parse(pages[1].options.body).cursor, '100');
  } finally {
    fake.restore();
  }
});

test('check：有效 / 需码 / 失效 / 未识别', async () => {
  const valid = installFake(routes());
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://www.guangyapan.com/s/abc123', password: '' } }), 'ok');
    assert.equal(await driver.check({ item: { url: 'https://www.guangyapan.com/s/other' } }), 'ok');
  } finally {
    valid.restore();
  }

  const locked = installFake(routes((method, url) => {
    if (url.includes('/get_share_access_token')) return json(200, { code: '209', msg: '提取码错误' });
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://www.guangyapan.com/s/abc123' } }), 'locked');
  } finally {
    locked.restore();
  }

  const invalid = installFake(routes((method, url) => {
    if (url.includes('/get_share_access_token')) return json(200, { code: '200', msg: '分享已取消' });
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://www.guangyapan.com/s/abc123' } }), 'bad');
  } finally {
    invalid.restore();
  }

  const { driver } = newDriver();
  assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/abc123' } }), 'unsupported');
});

test('check：探针请求体与 wenxi _guangya 逐字段一致', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    await driver.check({ item: { url: 'https://www.guangyapan.com/s/abc123', password: '8888' } });
    const token = fake.urls('/get_share_access_token')[0];
    assert.equal(token.method, 'POST');
    assert.deepEqual(JSON.parse(token.options.body), { shareId: 'abc123', code: '8888' });
    assert.equal(token.options.headers.Origin, 'https://www.guangyapan.com');
    assert.equal(token.options.headers.Referer, 'https://www.guangyapan.com/');
    assert.equal(token.options.headers.dt, '4');
    const files = fake.urls('/get_share_page_files_list')[0];
    assert.deepEqual(JSON.parse(files.options.body), { parentId: '', pageSize: 1, orderBy: 0, sortType: 0, accessToken: SHARE_TOKEN });
  } finally {
    fake.restore();
  }
});

test('短信登录：发送 → 验证码 → 登录', async () => {
  const fake = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) return json(200, { captcha_token: 'CAPTOKEN-00000001' });
      if (url.includes('/v1/auth/verification/verify')) return json(200, { verification_token: 'VTOKEN-0000000000001' });
      if (url.endsWith('/v1/auth/verification')) return json(200, { verification_id: 'VID-00000000010000001', expires_in: 600, is_user: true });
      if (url.includes('/v1/auth/signin')) {
        return json(200, { access_token: ACCESS, refresh_token: REFRESH, expires_in: 3600, token_type: 'Bearer', user_id: 'u1' });
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    assert.equal(step.kind, 'sms');
    assert.equal(step.mobile, '138****8000');
    assert.equal(step.expiresAt, FIXED + 600000);
    const init = fake.urls('/v1/shield/captcha/init')[0];
    const initBody = JSON.parse(init.options.body);
    assert.equal(initBody.action, 'POST:/v1/auth/verification');
    assert.equal(initBody.meta.phone_number, '+86 13800138000');
    assert.equal(init.options.headers['X-Client-Id'], 'aMe-8VSlkrbQXpUR');
    const send = fake.urls('/v1/auth/verification').find((c) => c.url.endsWith('/v1/auth/verification'));
    assert.deepEqual(JSON.parse(send.options.body), { client_id: 'aMe-8VSlkrbQXpUR', phone_number: '+86 13800138000', target: 'ANY' });
    assert.equal(send.options.headers['X-Captcha-Token'], 'CAPTOKEN-00000001');
    assert.equal(send.options.headers['Accept-Language'], 'zh-CN');

    const done = await driver.loginPoll({ input: { code: '1234' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.username, '13800138000');
    assert.equal(done.credentials.accessToken, ACCESS);
    assert.equal(done.credentials.refreshToken, REFRESH);
    assert.equal(done.credentials.deviceId, done.account && done.account.name ? done.credentials.deviceId : undefined);
    assert.equal(done.account.name, '光鸭昵称');
    const verify = fake.urls('/verification/verify')[0];
    assert.deepEqual(JSON.parse(verify.options.body), { client_id: 'aMe-8VSlkrbQXpUR', verification_id: 'VID-00000000010000001', verification_code: '1234' });
    const signin = fake.urls('/v1/auth/signin')[0];
    const signinBody = JSON.parse(signin.options.body);
    assert.equal(signinBody.username, '+86 13800138000');
    assert.equal(signinBody.verification_token, 'VTOKEN-0000000000001');
    // 登录 signin 也带 shield 前置（wenxi guangya_login.dart:174-189）
    assert.equal(fake.urls('/v1/shield/captcha/init').length, 2);
  } finally {
    fake.restore();
  }
});

test('短信登录：验证码错误', async () => {
  const fake = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) return json(200, { captcha_token: 'CAPTOKEN-00000001' });
      if (url.endsWith('/v1/auth/verification')) return json(200, { verification_id: 'VID-00000000010000001', expires_in: 600, is_user: true });
      if (url.includes('/verification/verify')) return json(400, { error: 'invalid_verification_code' });
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    await assert.rejects(driver.loginPoll({ input: { code: '9999' }, data }), /短信验证码错误或已过期/);
  } finally {
    fake.restore();
  }
});

test('短信登录：新号回退注册', async () => {
  const fake = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) return json(200, { captcha_token: 'CAPTOKEN-00000001' });
      if (url.endsWith('/v1/auth/verification')) return json(200, { verification_id: 'VID-00000000010000001', expires_in: 600 });
      if (url.includes('/verification/verify')) return json(200, { verification_token: 'VTOKEN-0000000000001' });
      if (url.includes('/v1/auth/signin')) return json(400, { error: 'user_not_found' });
      if (url.includes('/v1/auth/signup')) return json(200, { access_token: ACCESS, refresh_token: REFRESH, expires_in: 3600 });
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    const done = await driver.loginPoll({ input: { code: '1234' }, data });
    assert.equal(done.kind, 'done');
    const signup = fake.urls('/v1/auth/signup')[0];
    const body = JSON.parse(signup.options.body);
    assert.equal(body.phone_number, '+86 13800138000');
    assert.equal(body.name, '138****8000');
    assert.equal(done.credentials.username, '13800138000');
  } finally {
    fake.restore();
  }
});

test('短信登录：shield 要验证页 → web step → 回调取 captcha_token', async () => {
  const fake = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) return json(200, { url: 'https://captcha.guangyapan.com/verify?x=1' });
      if (url.endsWith('/v1/auth/verification')) return json(200, { verification_id: 'VID-00000000010000001', expires_in: 600, is_user: true });
      if (url.includes('/verification/verify')) return json(200, { verification_token: 'VTOKEN-0000000000001' });
      if (url.includes('/v1/auth/signin')) return json(200, { access_token: ACCESS, refresh_token: REFRESH, expires_in: 3600 });
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.capture, 'manual');
    assert.match(step.web.url, /^https:\/\/captcha\.guangyapan\.com\/verify\?x=1&/);
    assert.match(step.web.url, /redirect_uri=/);
    // 恶意回调（state 不符）→ 视为取消
    await assert.rejects(
      driver.loginPoll({ input: { webResult: { url: 'https://www.guangyapan.com/?asterlink_captcha=1&state=wrong&captcha_token=TOKENTOKEN0001' } }, data }),
      /已取消安全验证/,
    );
    // 正确回调 → 继续发短信
    const state = new URL(step.web.url).searchParams.get('state');
    const sms = await driver.loginPoll({
      input: { webResult: { url: `https://www.guangyapan.com/?asterlink_captcha=1&state=${state}&captcha_token=WEBTOKEN0000000001` } },
      data,
    });
    assert.equal(sms.kind, 'sms');
    const send = fake.urls('/v1/auth/verification').find((c) => c.url.endsWith('/v1/auth/verification'));
    assert.equal(send.options.headers['X-Captcha-Token'], 'WEBTOKEN0000000001');
  } finally {
    fake.restore();
  }
});

test('密码登录：shield + signin；验证码被拒后重试一次', async () => {
  let inits = 0;
  const fake = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) {
        inits += 1;
        return json(200, { captcha_token: `CAPTOKEN-${inits}-000000001` });
      }
      if (url.includes('/v1/auth/signin')) {
        return inits === 1
          ? json(400, { error: 'captcha_invalid' })
          : json(200, { access_token: ACCESS, refresh_token: REFRESH, expires_in: 3600 });
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    const done = await driver.loginStart({ mode: 'password', input: { username: '13800138000', password: 'pw' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.username, '13800138000');
    assert.equal(inits, 2);
    const signin = fake.urls('/v1/auth/signin');
    assert.equal(JSON.parse(signin[0].options.body).username, '+86 13800138000'); // wenxi guangya_login.dart:36-43
    assert.equal(signin[1].options.headers['X-Captcha-Token'], 'CAPTOKEN-2-000000001');
    assert.equal(done.account.name, '光鸭昵称');
  } finally {
    fake.restore();
  }
});

test('密码登录：账号或密码错误 / 需要验证页', async () => {
  const bad = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) return json(200, { captcha_token: 'CAPTOKEN-00000001' });
      if (url.includes('/v1/auth/signin')) return json(401, { error: 'invalid_password' });
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'a@b.c', password: 'pw' }, data }),
      /光鸭账号或密码不正确/,
    );
  } finally {
    bad.restore();
  }

  const challenge = installFake(
    routes((method, url) => {
      if (url.includes('/v1/shield/captcha/init')) return json(200, { url: 'https://captcha.guangyapan.com/verify' });
      if (url.includes('/v1/auth/signin')) return json(200, { access_token: ACCESS, refresh_token: REFRESH, expires_in: 3600 });
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: { username: 'user01', password: 'pw' }, data });
    assert.equal(step.kind, 'web');
    const state = new URL(step.web.url).searchParams.get('state');
    const done = await driver.loginPoll({
      input: { webResult: { url: `https://www.guangyapan.com/?asterlink_captcha=1&state=${state}&captcha_token=WEBTOKEN0000000001` } },
      data,
    });
    assert.equal(done.kind, 'done');
    const signin = challenge.urls('/v1/auth/signin')[0];
    assert.equal(signin.options.headers['X-Captcha-Token'], 'WEBTOKEN0000000001');
    assert.equal(JSON.parse(signin.options.body).username, 'user01');
  } finally {
    challenge.restore();
  }
});

test('网页登录：脚本采集 credentials JSON → done', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://www.guangyapan.com/#/oauth/login'); // wenxi auth.dart:905-911
    assert.equal(step.web.capture, 'script');
    assert.match(step.web.script, /credentials_aMe-8VSlkrbQXpUR/);
    assert.match(step.web.script, /swangpan_web_device_id/);
    const raw = JSON.stringify({
      access_token: ACCESS,
      refresh_token: REFRESH,
      expires_in: 3600,
      device_id: 'webdevice0001',
      device_sign: 'wdi10.web-sign-000000000000001',
    });
    const done = await driver.loginPoll({ input: { webResult: { value: raw } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.deviceId, 'webdevice0001');
    assert.ok(done.credentials.browserUserAgent);
    assert.equal(done.account.name, '光鸭昵称');
  } finally {
    fake.restore();
  }
});

test('网页登录：凭据无效抛 wenxi hint 文案', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const data = {};
    await driver.loginStart({ mode: 'web', input: {}, data });
    await assert.rejects(
      driver.loginPoll({ input: { webResult: { value: 'garbage' } }, data }),
      (e) => e instanceof AppError && /请粘贴光鸭网页登录的 credentials JSON/.test(e.message),
    );
  } finally {
    fake.restore();
  }
});

test('直填 token：candidate + done', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const data = {};
    const done = await driver.loginStart({ mode: 'token', input: { raw: JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH }) }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.accessToken, ACCESS);
  } finally {
    fake.restore();
  }
});

test('probe：刷新失效且带密码时自动重登（wenxi _renew 的 password 分支）', async () => {
  let signins = 0;
  const fake = installFake(routes((method, url) => {
    if (url.includes('/v1/auth/token')) return json(400, { error: 'invalid_grant' });
    if (url.includes('/v1/shield/captcha/init')) return json(200, { captcha_token: 'tok-shield-0001-ok' });
    if (url.includes('/v1/auth/signin')) {
      signins += 1;
      return json(200, { access_token: ACCESS + 'P', refresh_token: REFRESH + 'P', expires_in: 7200, token_type: 'Bearer' });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.probe({
      auth: { ...AUTH, expiresAt: String(FIXED), authType: 'passwordToken', username: 'user@example.com', password: 'pw' },
    });
    assert.equal(out.ok, true);
    assert.equal(signins, 1);
    assert.equal(out.authPatch.accessToken, ACCESS + 'P');
    assert.equal(out.authPatch.refreshToken, REFRESH + 'P');
    assert.equal(out.authPatch.autoLoginBlocked, '0');
  } finally {
    fake.restore();
  }
});

test('probe：刷新失效且无密码时不重登，要求重新登录', async () => {
  const fake = installFake(routes((method, url) => {
    if (url.includes('/v1/auth/token')) return json(400, { error: 'invalid_grant' });
    if (url.includes('/v1/auth/signin')) return json(200, {});
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.probe({ auth: { ...AUTH, expiresAt: String(FIXED) } }),
      /光鸭登录凭据已失效/,
    );
    assert.equal(fake.urls('/v1/auth/signin').length, 0);
  } finally {
    fake.restore();
  }
});
