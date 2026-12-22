'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { AliyunDriver } = require('../lib/drivers/aliyun');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { canonical } = require('../lib/drivers/index');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const API = 'https://api.aliyundrive.com';
const OPEN = 'https://open.aliyundrive.com/adrive/v1.0';
const hex = (n, ch) => ch.repeat(n);
const TOKEN_JSON = JSON.stringify({
  access_token: hex(32, 'a'),
  refresh_token: hex(32, 'r'),
  expires_at: String(FIXED + 3600_000),
});
// 会话已就绪的凭据（跳过 renew 与设备会话创建，focus 在业务链路）
const READY = {
  primary: hex(32, 'r'),
  accessToken: hex(32, 'a'),
  refreshToken: hex(32, 'r'),
  expiresAt: String(FIXED + 3600_000),
  userId: 'u1',
  nickname: '阿里用户',
  defaultDriveId: 'd1',
  resourceDriveId: 'd2',
  deviceId: 'D'.repeat(32),
  devicePrivateKey: hex(64, '3'),
  signature: hex(130, 'f'),
  sessionExpiresAt: String(FIXED + 3600_000),
};
const SHARE_URL = 'https://www.alipan.com/s/sid123';

const newDriver = (overrides = {}) => {
  /** @type {any[]} */
  const staged = [];
  /** @type {any[]} */
  const executed = [];
  const driver = new AliyunDriver({
    now: () => FIXED,
    stageCleanup: (c) => {
      staged.push(c);
      return `tok${staged.length}`;
    },
    runCleanup: async (c) => {
      executed.push(c);
    },
    ...overrides,
  });
  driver.base.listIntervalMs = 1; // 测试不等待 1s 节流
  return { driver, staged, executed };
};

// ───────── 基础 ─────────

test('canonical：aliyun 类型名已在集成别名表', () => {
  assert.equal(canonical('aliyun'), 'aliyun');
  assert.equal(canonical('aliyundrive'), null);
});

test('plausible / normalize：token JSON 或裸 refresh_token', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible(TOKEN_JSON), true);
  assert.equal(driver.plausible(hex(32, 'r')), true);
  assert.equal(driver.plausible(JSON.stringify({ access_token: hex(32, 'a') })), false, '缺 refresh_token 不合格');
  assert.equal(driver.plausible('short'), false);
  const raw = JSON.stringify({ refresh_token: hex(32, 'r'), access_token: hex(32, 'a') });
  assert.deepEqual(driver.candidate(raw).primary, hex(32, 'r'), 'aliyun 的 primary 存 refresh_token');
  assert.throws(() => driver.normalize('nope'), /请粘贴阿里云盘网页登录的 token JSON 或 refresh_token/);
});

// ───────── probe：刷新 + 设备会话 + 账号 ─────────

test('probe：过期 token 自动续期、建设备签名会话并带回账号', async () => {
  const fake = installFake((method, url) => {
    if (url === 'https://auth.aliyundrive.com/v2/account/token') {
      return {
        status: 200,
        body: {
          access_token: hex(32, 'b'),
          refresh_token: hex(32, 's'),
          expires_in: 7200,
          user_id: 'u1',
          nick_name: '阿里用户',
          default_drive_id: 'd1',
          resource_drive_id: 'd2',
        },
      };
    }
    if (url === 'https://user.aliyundrive.com/v2/user/get') return { status: 200, body: { user_id: 'u1', nick_name: '阿里用户' } };
    if (url === `${API}/users/v1/users/device/create_session`) return { status: 200, body: { result: true } };
    if (url === `${API}/v2/databox/get_personal_info`) {
      return { status: 200, body: { personal_space_info: { used_size: 100, total_size: 1000 } } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({
      auth: { primary: hex(32, 'r'), accessToken: hex(32, 'a'), refreshToken: hex(32, 'r'), expiresAt: String(FIXED - 1000) },
    });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '阿里用户', used: 100, total: 1000 });
    const renew = fake.urls('auth.aliyundrive.com/v2/account/token')[0];
    assert.deepEqual(JSON.parse(renew.options.body), { refresh_token: hex(32, 'r'), grant_type: 'refresh_token' });
    const session = fake.urls('/users/v1/users/device/create_session')[0];
    assert.equal(session.options.headers['X-Device-Id'].length, 36);
    assert.match(session.options.headers['X-Signature'], /^[0-9a-f]{130}$/);
    assert.match(session.options.headers['X-Canary'], /^client=web,app=adrive,version=v6\.8\.12$/);
    const patch = out.authPatch;
    assert.equal(patch.primary, hex(32, 's'), 'aliyun primary 存 refresh_token');
    assert.equal(patch.accessToken, hex(32, 'b'));
    assert.equal(patch.userId, 'u1');
    assert.match(patch.deviceId, /^[0-9a-f-]{36}$/);
    assert.match(patch.devicePrivateKey, /^[0-9a-f]{64}$/);
    assert.match(patch.signature, /^[0-9a-f]{130}$/);
    assert.equal(patch.sessionExpiresAt, String(FIXED + 25 * 60 * 1000));
  } finally {
    fake.restore();
  }
});

test('probe：refresh_token 已失效直接判定重新登录', async () => {
  const fake = installFake((method, url) =>
    url === 'https://auth.aliyundrive.com/v2/account/token' ? { status: 400, body: { code: 'InvalidParameter.RefreshToken' } } : null,
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.probe({
        auth: {
          primary: hex(32, 'r'),
          accessToken: hex(32, 'a'),
          refreshToken: hex(32, 'r'),
          expiresAt: String(FIXED - 1000), // 已过期 → 触发续期
        },
      }),
      /阿里云盘登录凭据已失效，请重新网页登录/,
    );
  } finally {
    fake.restore();
  }
});

// ───────── 分享解析与列目录（匿名） ─────────

const shareRoutes = (extra) => (method, url, options) => {
  const hit = extra ? extra(method, url, options) : undefined;
  if (hit !== undefined) return hit;
  if (url === `${API}/adrive/v3/share_link/get_share_by_anonymous`) return { status: 200, body: { share_name: '分享名' } };
  if (url === `${API}/v2/share_link/get_share_token`) return { status: 200, body: { share_token: 'ST' } };
  if (url === `${API}/adrive/v2/file/list_by_share`) {
    return {
      status: 200,
      body: {
        items: [
          { file_id: 'f1', name: 'a.mp4', type: 'file', size: 10, parent_file_id: 'root', content_hash_name: 'sha1', content_hash: hex(40, 'c'), updated_at: '2024-01' },
        ],
        next_marker: '',
      },
    };
  }
  return null;
};

test('shareResolve：匿名解析分享，请求体与 X-Share-Token 照协议', async () => {
  const fake = installFake(shareRoutes());
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: `${SHARE_URL}?pwd=ab12`, password: '', auth: null });
    assert.equal(out.share.title, '分享名');
    assert.equal(out.share.metadata.shareId, 'sid123');
    const anon = fake.urls('/adrive/v3/share_link/get_share_by_anonymous')[0];
    assert.deepEqual(JSON.parse(anon.options.body), { share_id: 'sid123' });
    assert.equal(anon.options.headers.Authorization, undefined, '匿名解析不带账号凭据');
    const token = fake.urls('/v2/share_link/get_share_token')[0];
    assert.deepEqual(JSON.parse(token.options.body), { share_id: 'sid123', share_pwd: 'ab12' });
    const list = fake.urls('/adrive/v2/file/list_by_share')[0];
    assert.deepEqual(JSON.parse(list.options.body), {
      share_id: 'sid123',
      parent_file_id: 'root',
      limit: 200,
      marker: '',
      all: false,
      fields: '*',
      url_expire_sec: 14400,
      order_by: 'name',
      order_direction: 'ASC',
    });
    assert.equal(list.options.headers['X-Share-Token'], 'ST');
    assert.deepEqual(out.files[0], {
      id: 'f1',
      name: 'a.mp4',
      displayName: null,
      isDirectory: false,
      size: 10,
      parentId: 'root',
      token: '',
      modifiedAt: '2024-01',
      thumbnailUrl: '',
      hashType: 'sha1',
      hashValue: hex(40, 'c'),
    });
  } finally {
    fake.restore();
  }
});

test('shareList：marker 分页直到取完', async () => {
  let page = 0;
  const fake = installFake(
    shareRoutes((method, url) => {
      if (url === `${API}/adrive/v2/file/list_by_share`) {
        page += 1;
        return page === 1
          ? { status: 200, body: { items: [{ file_id: 'f1', name: 'a', type: 'file', size: 1 }], next_marker: 'M1' } }
          : { status: 200, body: { items: [{ file_id: 'f2', name: 'b', type: 'file', size: 2 }], next_marker: '' } };
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const out = await driver.shareList({
      share: { mode: 'share', rootId: 'root', metadata: { shareId: 'sid123', passcode: '' }, sourceLink: { url: SHARE_URL, shareId: 'sid123', passcode: '' } },
      parent: 'root',
      auth: null,
    });
    assert.deepEqual(out.files.map((f) => f.id), ['f1', 'f2']);
    const bodies = fake.urls('/adrive/v2/file/list_by_share').map((c) => JSON.parse(c.options.body));
    assert.equal(bodies[1].marker, 'M1');
  } finally {
    fake.restore();
  }
});

test('快传链接：解析返回整包占位，check 走 getByAnonymous', async () => {
  const fake = installFake((method, url) => {
    if (url === `${API}/adrive/v1/share/getByAnonymous`) {
      return { status: 200, body: { share_id: 'tid1', name: '快传包', preview_file_list: [{ fid: 'x1' }] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://www.alipan.com/t/tid1', auth: null });
    assert.equal(out.files[0].id, 'aliyun-fast-transfer:tid1');
    assert.equal(out.files[0].isDirectory, true);
    const info = fake.urls('/adrive/v1/share/getByAnonymous')[0];
    assert.equal(info.options.headers['x-canary'] ?? info.options.headers['X-Canary'], 'client=web,app=adrive,version=v0.0.1');
    await assert.rejects(
      driver.shareFileUrl({
        share: out.share,
        file: out.files[0],
        auth: READY,
      }),
      /快传文件需先转存到网盘/,
    );
    assert.equal(await driver.check({ item: { url: 'https://www.alipan.com/t/tid1' } }), 'ok');
  } finally {
    fake.restore();
  }
});

// ───────── check（匿名探针） ─────────

test('check：有效 / 失效 / 需提取码 / 非本家链接', async () => {
  let tokenBody = { share_token: 'ST' };
  let listBody = { items: [{ file_id: 'f1' }] };
  const fake = installFake((method, url) => {
    if (url === `${API}/v2/share_link/get_share_token`) return { status: 200, body: tokenBody };
    if (url === `${API}/adrive/v2/file/list_by_share`) return { status: 200, body: listBody };
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'ok');
    const list = fake.urls('/adrive/v2/file/list_by_share')[0];
    assert.equal(list.options.headers['X-Share-Token'], 'ST');
    assert.equal(list.options.headers['x-canary'] ?? list.options.headers['X-Canary'], 'client=web,app=share,version=v2.3.1');
    assert.equal(list.options.headers.Cookie, undefined, '检测绝不带账号 Cookie');

    tokenBody = { code: 'ShareLink.Expired', success: false, message: 'share expired' };
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'bad');

    tokenBody = { code: 'InvalidResource.SharePwd', success: false, message: '提取码错误' };
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'locked');

    listBody = { code: 'ShareLink.Cancelled', success: false, message: '分享已取消' };
    tokenBody = { share_token: 'ST' };
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'bad');

    assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/1abc' } }), 'uncertain', '非本家链接按 wenxi 探针回 unknown');
  } finally {
    fake.restore();
  }
});

// ───────── 分享取链：必须登录 + 转存 ─────────

const openRoutes = (extra) => (method, url, options) => {
  const hit = extra ? extra(method, url, options) : undefined;
  if (hit !== undefined) return hit;
  if (url === 'https://api.oplist.org/alicloud/requests?driver=alicloud&driver_txt=alicloud_go&server_use=true') {
    const target = new URL('https://openapi.aliyundrive.com/oauth/authorize');
    target.searchParams.set('client_id', 'CLIENT');
    target.searchParams.set('redirect_uri', 'https://api.oplist.org/alicloud/callback');
    target.searchParams.set('state', 'st');
    return { status: 200, body: { text: target.toString() } };
  }
  if (url.startsWith('https://open.aliyundrive.com/oauth/users/authorize')) {
    return { status: 200, body: { redirectUri: 'https://api.oplist.org/alicloud/callback?code=CODE123&state=st' } };
  }
  if (url.startsWith('https://api.oplist.org/alicloud/callback?code=')) {
    const tokens = { access_token: hex(32, 'o'), refresh_token: hex(32, 'p'), token_type: 'Bearer', expires_in: 7200, user_id: 'u1' };
    const fragment = Buffer.from(JSON.stringify(tokens)).toString('base64');
    return { status: 302, body: '', headers: { location: [`https://api.oplist.org/alicloud/done#${fragment}`] } };
  }
  if (url === `${OPEN}/user/getDriveInfo`) return { status: 200, body: { user_id: 'u1', resource_drive_id: 'd2', backup_drive_id: '' } };
  if (url === `${OPEN}/openFile/create`) return { status: 200, body: { file_id: 'tmp1', name: 'folder', type: 'folder' } };
  if (url === `${API}/adrive/v2/file/copy`) return { status: 200, body: { file_id: 'new1' } };
  if (url === `${OPEN}/openFile/list`) {
    return { status: 200, body: { items: [{ file_id: 'new1', name: 'a.mp4', type: 'file', size: 10 }], next_marker: '' } };
  }
  if (url === `${OPEN}/openFile/getVideoPreviewPlayInfo`) {
    return {
      status: 200,
      body: {
        file_id: 'new1',
        drive_id: 'd2',
        video_preview_play_info: {
          live_transcoding_task_list: [
            { template_id: 'LD', template_width: 640, status: 'finished', url: 'https://cdn.aliyundrive.com/ld.m3u8' },
            { template_id: 'HD', template_width: 1280, status: 'finished', url: 'https://cdn.aliyundrive.com/hd.m3u8' },
          ],
        },
      },
    };
  }
  if (url === 'https://user.aliyundrive.com/v2/user/get') return { status: 200, body: { user_id: 'u1', resource_drive_id: 'd2', default_drive_id: 'd1' } };
  if (url === `${API}/v2/share_link/get_share_token`) return { status: 200, body: { share_token: 'ST' } };
  return null;
};

test('分享播放：OpenList 授权 → 建临时目录 → 转存 → 清晰度择优，清理只登记不执行', async () => {
  const fake = installFake(openRoutes());
  try {
    const { driver, staged, executed } = newDriver();
    const share = {
      mode: 'share',
      rootId: 'root',
      metadata: { shareId: 'sid123', passcode: '' },
      sourceLink: { url: SHARE_URL, shareId: 'sid123', passcode: '' },
    };
    const spec = await driver.shareFileUrl({
      share,
      file: { id: 'f1', name: 'a.mp4', isDirectory: false, size: 10 },
      auth: READY,
      forPlayback: true,
    });
    assert.equal(spec.url, 'https://cdn.aliyundrive.com/hd.m3u8', '按宽度择优取 HD');
    assert.equal(spec.fileName, 'a.mp4');
    assert.equal(spec.headers.Referer, 'https://www.aliyundrive.com/');
    assert.equal(spec.cleanupToken, 'tok1');
    assert.equal(executed.length, 0, '成功路线不清理，留给壳用完后清');
    assert.equal(staged.length, 1);
    assert.equal(staged[0].drive, 'aliyun');
    assert.equal(staged[0].args.folderId, 'tmp1');
    assert.match(staged[0].args.name, /^DsPlayer临时转存_[0-9a-f-]{36}$/);
    assert.equal(staged[0].args.credential.userId, 'u1', '清理记录固化凭据快照');

    const order = fake.calls.map((c) => c.url);
    const at = (fragment) => order.findIndex((u) => u.includes(fragment));
    assert.ok(at('/alicloud/requests') < at('/oauth/users/authorize'), '先 OpenList 申请授权');
    assert.ok(at('/oauth/users/authorize') < at('/alicloud/callback?code='), '再换开放凭据');
    assert.ok(at('/user/getDriveInfo') < at('/openFile/create'), '授权后选资源库建目录');
    assert.ok(at('/openFile/create') < at('/adrive/v2/file/copy'), '先建目录再转存');
    assert.ok(at('/adrive/v2/file/copy') < at('/openFile/list'), '转存后确认可见');
    assert.ok(at('/openFile/list') < at('/getVideoPreviewPlayInfo'));
    const copy = JSON.parse(fake.urls('/adrive/v2/file/copy')[0].options.body);
    assert.deepEqual(copy, {
      share_id: 'sid123',
      file_id: 'f1',
      auto_rename: true,
      to_parent_file_id: 'tmp1',
      to_drive_id: 'd2',
    });
    assert.equal(fake.urls('/adrive/v2/file/copy')[0].options.headers['X-Share-Token'], 'ST');
    assert.equal(fake.urls('/adrive/v2/file/copy')[0].options.headers['X-Signature'], undefined, '转存 copy 不走设备签名（signed:false）');
    const preview = JSON.parse(fake.urls('/getVideoPreviewPlayInfo')[0].options.body);
    assert.deepEqual(preview, { drive_id: 'd2', file_id: 'new1', category: 'live_transcoding', url_expire_sec: '14400' });
  } finally {
    fake.restore();
  }
});

test('分享下载：转存 batch → 列表确认 → get_download_url', async () => {
  const fake = installFake(
    openRoutes((method, url, options) => {
      if (url === `${API}/adrive/v2/file/createWithFolders`) return { status: 200, body: { file_id: 'tmp1', type: 'folder' } };
      if (url === `${API}/adrive/v4/batch`) {
        const body = JSON.parse(options.body);
        return {
          status: 200,
          body: {
            responses: body.requests.map((r) => ({ id: r.id, status: 200, body: { file_id: 'new1' } })),
          },
        };
      }
      if (url === `${API}/adrive/v3/file/list`) {
        return { status: 200, body: { items: [{ file_id: 'new1', name: 'a.mp4', type: 'file', size: 10, content_hash_name: 'sha1', content_hash: hex(40, 'c') }], next_marker: '' } };
      }
      if (url === `${API}/v2/file/get_download_url`) return { status: 200, body: { type: 'file', file_id: 'new1', size: 10, download_url: 'https://cdn.aliyundrive.com/a.mp4' } };
      return undefined;
    }),
  );
  try {
    const { driver, staged } = newDriver();
    const share = {
      mode: 'share',
      rootId: 'root',
      metadata: { shareId: 'sid123', passcode: '' },
      sourceLink: { url: SHARE_URL, shareId: 'sid123', passcode: '' },
    };
    const spec = await driver.shareFileUrl({
      share,
      file: { id: 'f1', name: 'a.mp4', isDirectory: false, size: 10, hashType: 'sha1', hashValue: hex(40, 'c') },
      auth: READY,
      forPlayback: false,
    });
    assert.equal(spec.url, 'https://cdn.aliyundrive.com/a.mp4');
    assert.equal(spec.expectedSize, 10);
    assert.equal(spec.checksumType, 'sha1');
    assert.equal(spec.cleanupToken, 'tok1');
    const batch = JSON.parse(fake.urls('/adrive/v4/batch')[0].options.body);
    assert.equal(batch.resource, 'file');
    assert.equal(batch.requests[0].url, '/file/copy');
    assert.equal(batch.requests[0].body.to_parent_file_id, 'tmp1');
    assert.equal(batch.requests[0].body.share_id, 'sid123');
    assert.equal(staged.length, 1);
    const download = fake.urls('/v2/file/get_download_url')[0];
    assert.equal((download.options.headers['x-canary'] ?? download.options.headers['X-Canary']), 'client=Android,app=adrive,version=v4.1.0');
    assert.equal(spec.expiresAt, FIXED + 14400 * 1000);
  } finally {
    fake.restore();
  }
});

test('转存失败：清理已登记的临时目录并透出错误', async () => {
  const fake = installFake(
    openRoutes((method, url) => {
      if (url === `${API}/adrive/v2/file/copy`) return { status: 200, body: { code: 'QuotaExhausted.Drive', success: false } };
      return undefined;
    }),
  );
  try {
    const { driver, staged, executed } = newDriver();
    const share = {
      mode: 'share',
      rootId: 'root',
      metadata: { shareId: 'sid123', passcode: '' },
      sourceLink: { url: SHARE_URL, shareId: 'sid123', passcode: '' },
    };
    await assert.rejects(
      driver.shareFileUrl({ share, file: { id: 'f1', name: 'a.mp4', isDirectory: false, size: 10 }, auth: READY, forPlayback: true }),
      /阿里云盘空间不足/,
    );
    assert.equal(executed.length, 1, '失败立即执行已登记的清理');
    assert.equal(executed[0].args.folderId, 'tmp1');
    assert.equal(staged.length, 1);
  } finally {
    fake.restore();
  }
});

test('转存失败且未登记清理：就地投回收站', async () => {
  const fake = installFake(
    openRoutes((method, url) => {
      if (url === `${API}/adrive/v2/file/copy`) return { status: 200, body: { code: 'QuotaExhausted.Drive', success: false } };
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    driver.base.stageCleanup = () => undefined; // 未登记形态（wenxi staged=false）
    const share = {
      mode: 'share',
      rootId: 'root',
      metadata: { shareId: 'sid123', passcode: '' },
      sourceLink: { url: SHARE_URL, shareId: 'sid123', passcode: '' },
    };
    await assert.rejects(
      driver.shareFileUrl({ share, file: { id: 'f1', name: 'a.mp4', isDirectory: false, size: 10 }, auth: READY, forPlayback: true }),
      /阿里云盘空间不足/,
    );
    const trash = fake.urls('/v2/recyclebin/trash')[0];
    assert.deepEqual(JSON.parse(trash.options.body), { drive_id: 'd2', file_id: 'tmp1' });
  } finally {
    fake.restore();
  }
});

// ───────── 个人盘 ─────────

test('personalList：默认资源库，按 drive_id 列目录', async () => {
  const fake = installFake((method, url) => {
    if (url === 'https://user.aliyundrive.com/v2/user/get') {
      return { status: 200, body: { user_id: 'u1', resource_drive_id: 'd2', default_drive_id: 'd1' } };
    }
    if (url === `${API}/adrive/v3/file/list`) return { status: 200, body: { items: [{ file_id: 'p1', name: 'x.mp4', type: 'file', size: 5 }], next_marker: '' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: '0', auth: READY });
    assert.equal(out.files[0].id, 'p1');
    const list = fake.urls('/adrive/v3/file/list')[0];
    assert.equal(JSON.parse(list.options.body).drive_id, 'd2', '资源库优先');
    assert.equal(list.options.headers.Authorization, `Bearer ${hex(32, 'a')}`);
    assert.equal(list.options.headers['X-Signature'], hex(130, 'f'));
  } finally {
    fake.restore();
  }
});

test('personalFileUrl：个人盘文件直接取下载直链', async () => {
  const fake = installFake((method, url) => {
    if (url === `${API}/v2/file/get_download_url`) return { status: 200, body: { type: 'file', file_id: 'p1', size: 5, download_url: 'https://cdn.aliyundrive.com/x.mp4' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const spec = await driver.personalFileUrl({
      file: { id: 'p1', name: 'x.mp4', isDirectory: false, size: 5 },
      auth: READY,
      forPlayback: false,
    });
    assert.equal(spec.url, 'https://cdn.aliyundrive.com/x.mp4');
    assert.equal(spec.cleanupToken, null);
    const body = JSON.parse(fake.urls('/v2/file/get_download_url')[0].options.body);
    assert.deepEqual(body, { drive_id: 'd2', file_id: 'p1', expire_sec: 14400 });
  } finally {
    fake.restore();
  }
});

// ───────── 临时目录清理 ─────────

test('runCleanup：校验目录名与归属后进回收站', async () => {
  const fake = installFake((method, url) => {
    if (url === `${API}/v2/file/get`) return { status: 200, body: { file_id: 'tmpX', type: 'folder', name: `DsPlayer临时转存_${'0'.repeat(36)}`, parent_file_id: 'root' } };
    if (url === `${API}/v2/recyclebin/trash`) return { status: 200, body: {} };
    return null;
  });
  try {
    const { driver } = newDriver();
    const name = `DsPlayer临时转存_${'0'.repeat(36)}`;
    await driver.runCleanup({ driveId: 'd2', folderId: 'tmpX', name, credential: READY });
    assert.deepEqual(JSON.parse(fake.urls('/v2/recyclebin/trash')[0].options.body), { drive_id: 'd2', file_id: 'tmpX' });
    await assert.rejects(driver.runCleanup({ driveId: 'd2', folderId: 'tmpX', name: '别删我', credential: READY }), /临时目录标识无效/);
    await assert.rejects(
      driver.runCleanup({ driveId: 'other', folderId: 'tmpX', name, credential: READY }),
      /阿里存储空间不属于当前账号/,
    );
    assert.equal(fake.calls.length, 2, '非法调用不发出任何请求');
  } finally {
    fake.restore();
  }
});

// ───────── 登录 ─────────

test('webLogin：alipan 网页登录读 localStorage.token', () => {
  const { driver } = newDriver();
  const target = driver.webLogin();
  assert.equal(target.url, 'https://www.alipan.com/drive');
  assert.equal(target.capture, 'localStorage');
  assert.deepEqual(target.storageKeys, ['token']);
  assert.deepEqual(target.storageOrigins, ['https://www.alipan.com']);
  assert.deepEqual(target.cookieDomains, ['https://www.alipan.com', 'https://auth.aliyundrive.com']);
});

test('网页登录：采集 token JSON → 校验账号 → done', async () => {
  const fake = installFake((method, url) => {
    if (url === 'https://user.aliyundrive.com/v2/user/get') return { status: 200, body: { user_id: 'u1', nick_name: '阿里用户' } };
    if (url === `${API}/v2/databox/get_personal_info`) return { status: 200, body: { personal_space_info: { used_size: 1, total_size: 2 } } };
    if (url === `${API}/users/v1/users/device/create_session`) return { status: 200, body: { result: true } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://www.alipan.com/drive');

    // 未采集到 → 原样重采
    const again = await driver.loginPoll({ input: { webResult: {} }, data });
    assert.equal(again.kind, 'web');

    const done = await driver.loginPoll({ input: { webResult: { storage: { token: TOKEN_JSON } } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, hex(32, 'r'));
    assert.equal(done.account.name, '阿里用户');
    assert.ok(done.credentials.devicePrivateKey, '登录时生成设备密钥并写入凭据');
    assert.match(done.credentials.browserUserAgent, /Chrome\/15[23]|Firefox\/145/, '绑定池内浏览器身份');
  } finally {
    fake.restore();
  }
});

test('直填登录：token JSON / 裸 refresh_token', async () => {
  const fake = installFake((method, url) => {
    if (url === 'https://auth.aliyundrive.com/v2/account/token') {
      return { status: 200, body: { access_token: hex(32, 'b'), refresh_token: hex(32, 's'), expires_in: 7200, user_id: 'u1' } };
    }
    if (url === 'https://user.aliyundrive.com/v2/user/get') return { status: 200, body: { user_id: 'u1', nick_name: '阿里用户' } };
    if (url === `${API}/v2/databox/get_personal_info`) return { status: 200, body: { personal_space_info: { used_size: 1, total_size: 2 } } };
    if (url === `${API}/users/v1/users/device/create_session`) return { status: 200, body: { result: true } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const done = await driver.loginStart({ mode: 'token', input: { raw: hex(32, 'r') }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, hex(32, 's'), '裸 refresh_token 续期后以新 refresh 为 primary');
    assert.equal(done.account.name, '阿里用户');
    await assert.rejects(driver.loginStart({ mode: 'face', input: {}, data }), /不支持该登录方式/);
  } finally {
    fake.restore();
  }
});

test('设备签名：摘要按 {appId}:{deviceId}:{userId}:{nonce} 组装', () => {
  const { deviceSign, SIGNATURE_APP_ID } = require('../lib/drivers/aliyun_protocol');
  const { createHash } = require('node:crypto');
  const privateKey = hex(64, '1');
  const signed = deviceSign({ privateKey, deviceId: 'D'.repeat(32), userId: 'u1', nonce: 0 });
  assert.match(signed.signature, /^[0-9a-f]{130}$/);
  assert.match(signed.publicKey, /^[0-9a-f]{130}$/);
  // 公钥推导正确性：同一私钥的公钥稳定
  const again = deviceSign({ privateKey, deviceId: 'D'.repeat(32), userId: 'u1', nonce: 0 });
  assert.equal(again.publicKey, signed.publicKey);
  assert.notEqual(again.signature, undefined);
  // 摘要组装：nonce 变化必须改变签名
  const withNonce = deviceSign({ privateKey, deviceId: 'D'.repeat(32), userId: 'u1', nonce: 1 });
  assert.notEqual(withNonce.signature, signed.signature);
  assert.equal(SIGNATURE_APP_ID, '5dde4e1bdf9e4966b387ba58f4b3fdc3');
  assert.throws(() => deviceSign({ privateKey: 'zz', deviceId: 'd', userId: 'u' }), /阿里设备密钥格式无效/);
});

test('登录失效：分享取链未登录明示', async () => {
  const { driver } = newDriver();
  const share = { mode: 'share', rootId: 'root', metadata: { shareId: 'sid' }, sourceLink: { url: SHARE_URL, shareId: 'sid' } };
  await assert.rejects(
    driver.shareFileUrl({ share, file: { id: 'f1', name: 'a.mp4', isDirectory: false, size: 1 }, auth: null }),
    LoginRequired,
  );
});
