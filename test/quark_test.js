'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { QuarkDriver } = require('../lib/drivers/quark');
const { UcDriver } = require('../lib/drivers/uc');
const { LoginRequired } = require('../lib/core/errors');
const { QuarkUcCapacityExceeded } = require('../lib/drivers/quark_uc');
const { canonical } = require('../lib/drivers/index');
const { installFake, ok, COOKIE, SHARE_URL, quarkPlaybackRoutes } = require('./helpers');

const AUTH = { primary: COOKIE, quarkSessionRefreshedAt: '0' };
const FIXED = 1_700_000_000_000;
const newDriver = (overrides = {}) => {
  /** @type {string[]} */
  const staged = [];
  /** @type {any[]} */
  const executed = [];
  const driver = new QuarkDriver({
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
  return { driver, staged, executed };
};

test('canonical：Web 源类型名归一', () => {
  assert.equal(canonical('quark'), 'quark');
  assert.equal(canonical('mobile'), 'c139');
  assert.equal(canonical('115'), '115');
  assert.equal(canonical('magnet'), null);
  assert.equal(canonical(undefined), null);
});

test('plausible / normalize：必须有 __pus 与 __puus', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible('__pus=a; __puus=b'), true);
  assert.equal(driver.plausible('__pus=a'), false);
  assert.equal(driver.plausible('a=1;\u0001'), false);
  assert.equal(driver.normalize(' Cookie: __pus=a; __puus=b '), '__pus=a; __puus=b');
  // 文案照 wenxi LoginCredentials.hint(quark/uc)
  assert.throws(() => driver.normalize('a=1'), /Cookie 需同时包含非空的 __pus 和 __puus/);
});

test('凭据不完整直接判登录失效，不发请求', async () => {
  const fake = installFake(() => ok({}));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.probe({ auth: { primary: 'a=1' } }), LoginRequired);
    assert.equal(fake.calls.length, 0);
  } finally {
    fake.restore();
  }
});

test('probe：注入云盘 UA 与 Cookie，带回账号信息', async () => {
  const fake = installFake(() => ok({ nickname: '测试用户', use_capacity: '123', total_capacity: '1024' }));
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '测试用户', used: 123, total: 1024 });
    const call = fake.urls('/member')[0];
    assert.equal(call.options.headers.Cookie, COOKIE);
    assert.match(call.options.headers['User-Agent'], /quark-cloud-drive\/2\.5\.20/);
    assert.match(call.url, /^https:\/\/drive-pc\.quark\.cn\/1\/clouddrive\/member\?pr=ucpro&fr=pc&fetch_subscribe=true&_ch=home$/);
  } finally {
    fake.restore();
  }
});

test('服务端刷新的 __puus 被吸收并出现在 authPatch', async () => {
  const fake = installFake((m, url) =>
    url.includes('/member')
      ? ok({}, { headers: { 'set-cookie': ['__puus=FRESH; Path=/; Domain=.quark.cn', 'other=x; Path=/'] } })
      : null,
  );
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.authPatch.primary, '__pus=P; __puus=FRESH');
    assert.equal(out.authPatch.quarkSessionRefreshedAt, String(FIXED));
  } finally {
    fake.restore();
  }
});

test('登录失效时刷新会话并重试一次', async () => {
  let memberCalls = 0;
  const fake = installFake((m, url) => {
    if (url.includes('/1/clouddrive/config')) {
      return ok({}, { headers: { 'set-cookie': ['__puus=RENEWED; Path=/; Domain=.quark.cn'] } });
    }
    if (url.includes('/member')) {
      memberCalls += 1;
      return memberCalls === 1 ? { status: 200, body: { status: 401, code: 31001 } } : ok({ nickname: 'N', use_capacity: '1', total_capacity: '2' });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.equal(memberCalls, 2);
    assert.equal(out.authPatch.primary, '__pus=P; __puus=RENEWED');
    const refresh = fake.urls('/1/clouddrive/config')[0];
    assert.equal(refresh.options.headers.Cookie, '__pus=P');
  } finally {
    fake.restore();
  }
});

test('刷新后仍失效则判定重新登录', async () => {
  const fake = installFake((m, url) =>
    url.includes('/1/clouddrive/config') ? ok({}) : { status: 200, body: { status: 401, code: 0 } },
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.probe({ auth: AUTH }), LoginRequired);
    // 首次即失效且刷新无果：原样返回该响应，由 success() 判定重新登录（不重复请求）
    assert.equal(fake.urls('/member').length, 1);
  } finally {
    fake.restore();
  }
});

test('分享解析：游客可用，URL 与请求体照协议', async () => {
  const fake = installFake(quarkPlaybackRoutes());
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: `${SHARE_URL}?pwd=4f3k`, auth: null });
    assert.equal(out.share.title, '分享标题');
    assert.equal(out.share.rootId, 'rootfid');
    assert.equal(out.share.metadata.stoken, 'STOKEN');
    const token = fake.urls('/share/sharepage/token')[0];
    assert.equal(token.method, 'POST');
    assert.deepEqual(JSON.parse(token.options.body), { pwd_id: 'abc123', passcode: '4f3k', support_visit_limit_private_share: true });
    assert.deepEqual(out.files[0], {
      id: 'f1',
      name: 'a.mp4',
      displayName: 'a.mp4',
      size: 100,
      isDirectory: false,
      parentId: 'rootfid',
      token: 'TOK1',
      modifiedAt: '2024',
      thumbnailUrl: '',
      hashType: null,
      hashValue: null,
    });
    assert.match(fake.urls('/share/sharepage/detail')[0].url, /pdir_fid=rootfid&ver=2&_page=1&_size=100/);
  } finally {
    fake.restore();
  }
});

test('播放取链：转存 → 快传授权 → 直链，临时目录先登记后清理', async () => {
  const fake = installFake(quarkPlaybackRoutes());
  try {
    const { driver, staged, executed } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    const spec = await driver.shareFileUrl({ share, file: files[0], auth: AUTH, forPlayback: true });
    assert.equal(spec.url, 'https://dl.quark.cn/play/a.mp4');
    assert.equal(spec.headers.Cookie, COOKIE);
    assert.equal(spec.cleanupToken, 'tok1');
    assert.equal(staged.length, 1);
    assert.equal(executed.length, 0);
    assert.equal(fake.urls('/file/delete').length, 0);

    const order = fake.calls.map((c) => c.url);
    const at = (fragment) => order.findIndex((u) => u.includes(fragment));
    assert.ok(at('/1/clouddrive/file?') < at('/share/sharepage/save'));
    assert.ok(at('/share/sharepage/save') < at('/chat/conv/msg/batch_send'));
    assert.ok(at('/chat/conv/msg/batch_send') < at('/chat/conv/file/acquire_dl_token'));
    assert.ok(at('/acquire_dl_token') < at('/file/download?pr=ucpro&fr=pc&sys=win32&ve=3.23.2'));
    const download = JSON.parse(fake.urls('ve=3.23.2')[0].options.body);
    // 快传针对转存后的新文件，不是分享里的原 fid
    assert.deepEqual(download, { fids: ['newfid'], speedup_session: '', token: 'DLTOKEN' });
    const save = JSON.parse(fake.urls('/share/sharepage/save')[0].options.body);
    assert.equal(save.fid_list[0], 'f1');
    assert.equal(save.scene, 'link');
    assert.equal(save.to_pdir_fid, 'trdir');
  } finally {
    fake.restore();
  }
});

test('空间不足：回退免转存分享直链', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => {
      if (url.includes('/share/sharepage/save')) return { status: 200, body: { status: 200, code: 32003, message: 'capacity limit' } };
      if (url.includes('ve=6.9.7.761')) return ok([{ fid: 'f1', download_url: 'https://dl.quark.cn/direct/a.mp4', size: 100 }]);
      if (url.startsWith('https://dl.quark.cn/direct/')) {
        return { status: 206, body: 'x', headers: { 'content-range': ['bytes 0-0/100'], 'content-length': ['1'] } };
      }
      return undefined;
    }),
  );
  try {
    const { driver, executed } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    const spec = await driver.shareFileUrl({ share, file: files[0], auth: AUTH, forPlayback: true });
    assert.equal(spec.url, 'https://dl.quark.cn/direct/a.mp4');
    assert.match(spec.headers['User-Agent'], /QuarkPC\/6\.9\.7\.761/);
    assert.equal(spec.headers.Referer, 'https://pan.quark.cn/');
    assert.equal(executed.length, 1);
    const peek = fake.calls.find((c) => c.url.startsWith('https://dl.quark.cn/direct/'));
    assert.equal(peek.options.headers.Range, 'bytes=0-0');
  } finally {
    fake.restore();
  }
});

test('转存任务失败：立即清理临时目录并透出错误', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => (url.includes('/1/clouddrive/task?') ? ok({ status: 3, message: '保存失败' }) : undefined)),
  );
  try {
    const { driver, executed } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: AUTH }), /保存失败/);
    assert.equal(executed.length, 1);
    assert.deepEqual(JSON.parse(executed[0].body), { action_type: 2, filelist: ['trdir'], exclude_fids: [] });
  } finally {
    fake.restore();
  }
});

test('分享播放未登录：明示需要登录', async () => {
  const fake = installFake(quarkPlaybackRoutes());
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: null });
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: null }), /分享下载需要登录账号/);
  } finally {
    fake.restore();
  }
});

test('check：有效 / 失效 / 需码 / 非本家链接', async () => {
  let detail = ok({ list: [{ fid: 'f1' }] });
  const fake = installFake((m, url) => {
    if (url.includes('/share/sharepage/token')) return ok({ stoken: 'S' });
    if (url.includes('/share/sharepage/detail')) return detail;
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'ok');
    detail = ok({ is_expire: true, list: [] });
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'bad');
    assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/1abc' } }), 'unsupported');
    const probeCall = fake.urls('/share/sharepage/token')[0];
    assert.equal(probeCall.options.headers.Cookie, undefined, '检测绝不带账号 Cookie');
    assert.equal(probeCall.options.headers['User-Agent'], 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36');
  } finally {
    fake.restore();
  }
});

test('check：接口报 41008 判为需提取码', async () => {
  const fake = installFake(() => ({ status: 200, body: { status: 400, code: '41008', message: 'passcode error' } }));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'locked');
  } finally {
    fake.restore();
  }
});

test('UC 驱动：网页 UA、转存走 fast.uc.cn 来源', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => {
      if (url.includes('/1/clouddrive/member')) return ok({ nickname: 'UC用户', use_capacity: '1', total_capacity: '2' });
      return undefined;
    }),
  );
  try {
    const driver = new UcDriver({ now: () => FIXED });
    const out = await driver.probe({ auth: { primary: COOKIE } });
    assert.equal(out.account.name, 'UC用户');
    assert.equal(fake.calls[0].url.startsWith('https://pc-api.uc.cn/'), true);
  } finally {
    fake.restore();
  }
});

test('容量错误类型可被上层识别', () => {
  assert.ok(new QuarkUcCapacityExceeded() instanceof Error);
});

test('会话刷新后同操作的后续请求带新 Cookie（headers 取当前会话）', async () => {
  let members = 0;
  const fake = installFake((m, url) => {
    if (url.includes('/1/clouddrive/config')) {
      return ok({}, { headers: { 'set-cookie': ['__puus=RENEWED; Path=/; Domain=.quark.cn'] } });
    }
    if (url.includes('/1/clouddrive/member')) {
      members += 1;
      return members === 1
        ? { status: 200, body: { status: 401, code: 31001 } }
        : ok({ use_capacity: '1', total_capacity: '2' });
    }
    if (url.includes('/account/info')) return { status: 200, body: { success: true, data: { nickname: '网页昵称' } } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.account.name, '网页昵称');
    // wenxi：CookieCloudConnector.headers 在会话内恒用刷新后的 session.cookie
    const info = fake.urls('pan.quark.cn/account/info')[0];
    assert.equal(info.options.headers.Cookie, '__pus=P; __puus=RENEWED');
  } finally {
    fake.restore();
  }
});

test('refreshedAt 字段严格按 int.tryParse 解析（带尾巴视为 0 → 触发续期）', async () => {
  const fake = installFake(quarkPlaybackRoutes());
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    await driver.shareFileUrl({
      share,
      file: files[0],
      auth: { ...AUTH, quarkSessionRefreshedAt: `${FIXED}abc` },
      forPlayback: true,
    });
    // parseInt 会把 '1700…abc' 解析成有效时间戳而跳过续期；Dart int.tryParse 返回 null → 刷新
    assert.equal(fake.urls('/1/clouddrive/config').length, 1);
  } finally {
    fake.restore();
  }
});

test('UC 会话续期请求用网页 UA（wenxi：uc 走 webUserAgent）', async () => {
  let members = 0;
  const fake = installFake((m, url) => {
    if (url.includes('/1/clouddrive/config')) {
      return ok({}, { headers: { 'set-cookie': ['__puus=R; Path=/; Domain=.uc.cn'] } });
    }
    if (url.includes('/1/clouddrive/member')) {
      members += 1;
      return members === 1 ? { status: 200, body: { status: 401, code: 31001 } } : ok({ nickname: 'U', use_capacity: '1', total_capacity: '2' });
    }
    return null;
  });
  try {
    const driver = new UcDriver({ now: () => FIXED });
    const out = await driver.probe({ auth: { primary: COOKIE } });
    assert.equal(out.ok, true);
    const refresh = fake.urls('/1/clouddrive/config')[0];
    assert.doesNotMatch(refresh.options.headers['User-Agent'], /uc-cloud-drive/);
    assert.match(refresh.options.headers['User-Agent'], /Chrome\/120\.0\.0\.0/);
    assert.equal(out.authPatch.ucSessionRefreshedAt, String(FIXED));
  } finally {
    fake.restore();
  }
});

test('UC：目录文件不能取链，文案恒为下载口径（wenxi _prepare）', async () => {
  const fake = installFake(() => null);
  try {
    const driver = new UcDriver({ now: () => FIXED });
    const share = { mode: 'share', title: 't', rootId: '0', metadata: { shareId: 'x', stoken: 's', cookie: COOKIE }, sourceLink: null };
    const file = { id: 'd1', name: '目录', displayName: null, size: 0, isDirectory: true, parentId: '0', token: 'tk', modifiedAt: '', thumbnailUrl: '', hashType: null, hashValue: null };
    await assert.rejects(driver.shareFileUrl({ share, file, auth: { primary: COOKIE } }), /文件夹不能直接下载/);
    assert.equal(fake.calls.length, 0);
  } finally {
    fake.restore();
  }
});

test('快传播放：网络失败原样透传，不包装成播放响应错误', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => (url.includes('/chat/conv/msg/batch_send') ? null : undefined)),
  );
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    await assert.rejects(
      driver.shareFileUrl({ share, file: files[0], auth: AUTH, forPlayback: true }),
      (e) => e.code === 'network',
    );
  } finally {
    fake.restore();
  }
});

test('快传播放：size 字段存在但解析失败视为无效（wenxi tryParse ?? -1）', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) =>
      url.includes('/1/clouddrive/file/download')
        ? ok([{ fid: 'newfid', file_name: 'a.mp4', download_url: 'https://dl.quark.cn/play/a.mp4', size: 'abc' }])
        : undefined,
    ),
  );
  try {
    const { driver } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    await assert.rejects(
      driver.shareFileUrl({ share, file: files[0], auth: AUTH, forPlayback: true }),
      /夸克播放文件大小无效/,
    );
  } finally {
    fake.restore();
  }
});

test('token 响应非 JSON：透出「服务响应不是有效 JSON」而非请求失败（success 不吞解析异常）', async () => {
  const fake = installFake(() => ({ status: 200, body: '<html>' }));
  try {
    const { driver } = newDriver();
    // wenxi CookieCloudConnector.success 里 result.json 的解析异常原样冒出，
    // 不被 providerError 的「请求失败（HTTP …）」覆盖
    await assert.rejects(driver.shareResolve({ url: SHARE_URL, auth: AUTH }), /服务响应不是有效 JSON/);
  } finally {
    fake.restore();
  }
});

test('游客请求不携带空 Cookie 头（对应 dio 过滤空值头）', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('/share/sharepage/token')) return ok({ title: 'T', first_fid: '0', stoken: 'S' });
    if (url.includes('transfer_share/detail')) {
      return ok({ list: [{ fid: 'f1', file_name: 'a.mp4', isdir: 0, size: 5, share_fid_token: 'T', md5: '' }] });
    }
    return null;
  });
  try {
    const driver = new UcDriver({ now: () => FIXED });
    const out = await driver.shareResolve({ url: 'https://drive.uc.cn/s/abc123', auth: null });
    assert.equal(out.files.length, 1);
    const token = fake.urls('/share/sharepage/token')[0];
    assert.equal(token.options.headers.Cookie, undefined);
    assert.equal(token.options.headers.Origin, 'https://drive.uc.cn');
  } finally {
    fake.restore();
  }
});

test('空间不足回退直链：直链接口响应格式异常的文案对齐 wenxi', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => {
      if (url.includes('/share/sharepage/save')) return { status: 200, body: { status: 200, code: 32003, message: 'capacity limit' } };
      if (url.includes('ve=6.9.7.761')) return { status: 200, body: 'not-json' };
      return undefined;
    }),
  );
  try {
    const { driver, executed } = newDriver();
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: AUTH });
    await assert.rejects(
      driver.shareFileUrl({ share, file: files[0], auth: AUTH, forPlayback: true }),
      /分享直链接口暂不可用：下载接口响应格式异常/,
    );
    // 直链失败后照 wenxi 允许账号路线收敛：临时目录已清理
    assert.equal(executed.length, 1);
  } finally {
    fake.restore();
  }
});

test('个人盘下载：默认走快传通道（自会话四步，直链换下载 UA）', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('/1/clouddrive/member')) return ok({ nickname: '测试用户', use_capacity: '1', total_capacity: '1024' });
    if (url.includes('/chat/conv/list')) return ok({ conversations: [{ conversation_id: 'own1', conv_type: 3 }] });
    if (url.includes('/chat/conv/msg/list')) return ok({ msgs: [] });
    if (url.includes('/chat/conv/msg/batch_send')) {
      return ok({ send_msg_list: [{ store_msg_id: 'm9', conversation_id: 'own1', conversation_type: 3, fid: 'pf1' }] });
    }
    if (url.includes('/chat/conv/file/acquire_dl_token')) return ok({ token: 'DLTOKEN' });
    if (url.includes('/1/clouddrive/file/download')) {
      return ok([{ fid: 'pf1', file_name: 'a.mp4', download_url: 'https://d1.drive.quark.cn/here/a.mp4', size: 100 }]);
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const spec = await driver.personalFileUrl({ file: { id: 'pf1', name: 'a.mp4', size: 100, isDirectory: false }, auth: AUTH });
    assert.equal(spec.url, 'https://d1.drive.quark.cn/here/a.mp4');
    // wenxi 2.6.0：快传下载直链换专用下载 UA（resolvedDownloadHeaders）
    assert.equal(spec.headers['User-Agent'], 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36');
    const order = fake.calls.map((c) => c.url);
    const at = (fragment) => order.findIndex((u) => u.includes(fragment));
    assert.ok(at('/chat/conv/list') >= 0, '先查自有会话');
    assert.ok(at('/chat/conv/msg/list') > at('/chat/conv/list'), '再复用已有消息');
    assert.ok(at('/chat/conv/msg/batch_send') > at('/chat/conv/msg/list'), '无已有消息才发送');
    assert.ok(at('/acquire_dl_token') > at('/chat/conv/msg/batch_send'));
    assert.ok(at('ve=3.23.2') > at('/acquire_dl_token'));
    const download = JSON.parse(fake.urls('/1/clouddrive/file/download')[0].options.body);
    assert.deepEqual(download, { fids: ['pf1'], token: 'DLTOKEN' });
  } finally {
    fake.restore();
  }
});

test('个人盘下载：快传会话缺失回退转存下载', async () => {
  let downloads = 0;
  const fake = installFake((m, url) => {
    if (url.includes('/1/clouddrive/member')) return ok({ nickname: '测试用户', use_capacity: '1', total_capacity: '1024' });
    if (url.includes('/chat/conv/list')) return ok({ conversations: [] });
    if (url.includes('/1/clouddrive/file/download')) {
      downloads += 1;
      return ok([{ fid: 'pf1', file_name: 'a.mp4', download_url: 'https://dl.quark.cn/fallback/a.mp4', size: 100 }]);
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const spec = await driver.personalFileUrl({ file: { id: 'pf1', name: 'a.mp4', size: 100, isDirectory: false }, auth: AUTH });
    assert.equal(spec.url, 'https://dl.quark.cn/fallback/a.mp4');
    assert.equal(downloads, 1, '回退到普通 file/download');
    assert.equal(fake.urls('/chat/conv/msg/batch_send').length, 0, '会话缺失直接回退，不再发消息');
    assert.equal(fake.urls('/chat/conv/list').length, 1);
  } finally {
    fake.restore();
  }
});

test('个人盘下载：快传 401 登录失效透出，不回退', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('/1/clouddrive/member')) return ok({ nickname: '测试用户', use_capacity: '1', total_capacity: '1024' });
    if (url.includes('/chat/conv/list')) return { status: 401, body: { code: 401 } };
    if (url.includes('/1/clouddrive/file/download')) return ok([{ fid: 'pf1', download_url: 'https://dl.quark.cn/x', size: 100 }]);
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.personalFileUrl({ file: { id: 'pf1', name: 'a.mp4', size: 100, isDirectory: false }, auth: AUTH }),
      LoginRequired,
    );
    assert.equal(fake.urls('/1/clouddrive/file/download').length, 0, '登录失效不回退');
  } finally {
    fake.restore();
  }
});
