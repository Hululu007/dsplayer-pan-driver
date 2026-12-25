'use strict';
// 中国移动云盘驱动离线用例。响应样本按 wenxi 读取字段的方式反推，不触网。
// 锚点：lib/data/providers/c139.dart（协议/连接器）、lib/domain/auth.dart:87-133/475-479/505-506/880-890
// （c139 凭据与网页登录目标）、lib/domain/links.dart:591-663（_mobileShareId）、
// lib/data/resource_link_probe.dart:639-697（_c139 探针）。

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { gunzipSync } = require('node:zlib');
const { C139Driver, C139Protocol } = require('../lib/drivers/c139');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { aesCbc } = require('../lib/core/crypto');
const { installFake, json } = require('./helpers');

const FIXED = 1_700_000_000_000;
// Cookie 里带 auth_token + 账号密文 → 现算 Basic authorization（wenxi auth.dart:104-120）
const COOKIE = 'auth_token=TOKEN123; ORCHES-I-ACCOUNT-ENCRYPT=MTM4MDAxMzgwMDA=; ud_id=UDOMAIN; skey=SKEY123; Os_SSo_Sid=SSO; RMKEY=RMK';
const AUTH = { primary: COOKIE };
const BASIC = `Basic ${Buffer.from('pc:13800138000:TOKEN123', 'utf8').toString('base64')}`;

const QUOTA = { success: true, resultCode: '0', data: { diskInfo: { diskSize: '10240', freeDiskSize: '8000' } } }; // wenxi c139.dart:84-109
const GENERAL = {
  resultCode: '0',
  data: { outLinkGeneral: [{ lkName: '测试分享', passwd: '8888' }] },
}; // wenxi c139.dart:406-418
const LIST_SHARE = {
  resultCode: '0',
  data: {
    caLst: [{ caID: 'C1', caName: '目录', udTime: '2024-01-01 10:00:00' }],
    coLst: [{ coID: 'F1', coName: 'a.mp4', coSize: 100, coType: 1, thumbnailUrls: [{ style: 'large', url: 'https://thumb/large' }] }],
  },
}; // wenxi c139.dart:929-984
const PERSONAL_LIST = { resultCode: '0', data: { items: [{ fileId: 'P1', name: 'p.mp4', size: 100, type: 'file', updatedAt: '2024-01-02' }], nextPageCursor: 'null' } }; // wenxi c139.dart:991-1033
const DOWNLOAD = { resultCode: '0', data: { downloadUrl: 'https://dl.yun.139.com/f' } }; // wenxi c139.dart:1255-1263

const newDriver = (overrides = {}) => {
  const staged = [];
  const driver = new C139Driver({
    now: () => FIXED,
    stageCleanup: (c) => {
      staged.push(c);
      return `tok${staged.length}`;
    },
    runCleanup: async () => undefined,
    ...overrides,
  });
  return { driver, staged };
};

/** 公共路由。 */
function routes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.includes('/user/disk/quota/detail')) return json(200, QUOTA);
    if (url.includes('IOutLink/getOutLinkGeneral')) return json(200, GENERAL);
    if (url.includes('IOutLink/getOutLinkInfoV6')) return json(200, LIST_SHARE);
    if (url.includes('/hcy/file/list')) return json(200, PERSONAL_LIST);
    if (url.includes('/hcy/file/getDownloadUrl')) return json(200, DOWNLOAD);
    return null;
  };
}

test('meta：网页 + 直填 Cookie 登录', () => {
  const { driver } = newDriver();
  const meta = driver.meta();
  assert.equal(meta.id, 'c139');
  assert.equal(meta.label, '中国移动云盘');
  assert.deepEqual(meta.loginModes, ['web', 'cookie']);
  assert.equal(meta.supportsShare, true);
  assert.equal(meta.probeable, true);
});

test('webLogin：目标与 Cookie 判据（wenxi auth.dart:880-890）', () => {
  const { driver } = newDriver();
  const web = driver.webLogin();
  assert.equal(web.url, 'https://yun.139.com/w/');
  assert.equal(web.capture, 'cookie');
  assert.ok(web.cookieDomains.includes('https://yun.139.com'));
  assert.deepEqual(web.readyWhen, { type: 'cookie_has', names: ['auth_token', 'ORCHES-I-ACCOUNT-ENCRYPT', 'ud_id'] });
});

test('凭据：c139Cookie / Authorization 现算 / plausible / candidate', () => {
  const { driver } = newDriver();
  assert.equal(C139Driver.cookieValue(COOKIE, 'AUTH_TOKEN'), 'TOKEN123'); // 键名大小写不敏感
  assert.equal(C139Driver.cookieValue(COOKIE, 'ud_id'), 'UDOMAIN');
  assert.equal(C139Driver.authorizationOf(COOKIE), BASIC);
  // 显式 authorization Cookie 优先
  const explicit = C139Driver.authorizationOf('authorization=Basic AAA; auth_token=X');
  assert.equal(explicit, 'Basic AAA');
  // 缺账号密文 → 不完整
  assert.equal(C139Driver.authorizationOf('auth_token=T'), '');
  assert.equal(driver.plausible(COOKIE), true);
  assert.equal(driver.plausible('Os_SSo_Sid=A; RMKEY=B'), true);
  assert.equal(driver.plausible('foo=bar'), false);
  const candidate = driver.candidate(COOKIE);
  assert.equal(candidate.authorization, BASIC);
  assert.equal(candidate.userDomainId, 'UDOMAIN');
  assert.throws(() => driver.normalize('foo=bar'), /请在移动云盘首页复制完整 Cookie/);
});

test('协议：AES 请求体加解密 + gzip 响应 + mcloud-sign 格式', () => {
  const plain = JSON.stringify({ a: '中文(括号)' });
  const encrypted = C139Protocol.encrypt(plain);
  assert.equal(C139Protocol.decrypt(encrypted), plain);
  // 加密体是 base64(iv16+cipher)
  const raw = Buffer.from(encrypted, 'base64');
  assert.equal(raw.length % 16, 0);
  assert.ok(raw.length > 16);
  // Dart Uri.encodeComponent 与 encodeURIComponent 的差异：!'()* 也要编码
  assert.equal(C139Protocol.encodeComponent("(x)'*!"), '%28x%29%27%2A%21');
  // gzip 叠加（wenxi c139.dart:55-64）
  const gz = gunzipSync.input ? null : null;
  const gzip = require('node:zlib').gzipSync(Buffer.from(plain));
  const iv = Buffer.alloc(16, 9);
  const gzipEnvelope = Buffer.concat([iv, aesCbc(true, gzip, Buffer.from('PVGDwmcvfs1uV3d1', 'utf8'), iv)]).toString('base64');
  assert.equal(C139Protocol.decrypt(gzipEnvelope), plain);
  // mcloud-sign：时间戳,16 位随机数,大写 32 位 hex（wenxi c139.dart:28-41）
  const sign = C139Protocol.signHeader(plain);
  const parts = sign.split(',');
  assert.equal(parts.length, 3);
  assert.match(parts[0], /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.match(parts[1], /^[A-Za-z0-9]{16}$/);
  assert.match(parts[2], /^[0-9A-F]{32}$/);
  // 签名对固定时间戳/随机数可复算
  assert.equal(C139Protocol.calculateSign(plain, parts[0], parts[1]), parts[2]);
});

test('probe：quota/detail + cloudHeaders 固定头组 + UA 池替换设备信息', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH } });
    assert.equal(out.ok, true);
    // freeDiskSize 反推已用量（wenxi c139.dart:89-91）
    assert.deepEqual(out.account, { name: '13800138000', used: 2240 * 1024 * 1024, total: 10240 * 1024 * 1024 });
    const call = fake.urls('/user/disk/quota/detail')[0];
    const headers = call.options.headers;
    assert.equal(headers.Authorization, BASIC);
    assert.match(headers['mcloud-sign'], /^[0-9: -]+,[A-Za-z0-9]{16},[0-9A-F]{32}$/);
    assert.equal(headers['mcloud-version'], '7.17.9');
    assert.equal(headers['mcloud-client'], '10701');
    assert.equal(headers['x-huawei-channelSrc'], '10000034');
    assert.equal(headers['x-yun-api-version'], 'v1');
    assert.equal(headers.caller, 'web');
    assert.equal(headers['CMS-DEVICE'], 'default');
    assert.equal(headers.Cookie, COOKIE);
    assert.equal(headers['mcloud-skey'], 'SKEY123');
    assert.equal(headers.Origin, 'https://yun.139.com');
    assert.equal(headers.Referer, 'https://yun.139.com/');
    // UA Chrome/120 属普通浏览器 → 池身份替换，X-Deviceinfo 同步（wenxi cloud_browser_ua.dart）
    assert.notEqual(headers['User-Agent'].includes('Chrome/120.0.0.0'), true);
    assert.match(headers['X-Deviceinfo'], /\|(chrome|edge|firefox)\|\d+\.0\.0\.0\|/);
    assert.match(headers['x-yun-client-info'], /\|(chrome|edge|firefox)\|\d+\.0\.0\.0\|/);
    // 请求体为明文 JSON（个人云接口不加密）
    assert.deepEqual(JSON.parse(call.options.body), { userDomainId: 'UDOMAIN' });
  } finally {
    fake.restore();
  }
});

test('probe：quota/detail 失败回退 getPersonalDiskInfo；登录失效不回退', async () => {
  let quotaCalls = 0;
  const fake = installFake(routes((m, url) => {
    if (url.includes('/user/disk/quota/detail')) {
      quotaCalls += 1;
      return json(200, { resultCode: '500', desc: '内部错误' });
    }
    if (url.includes('/user/disk/getPersonalDiskInfo')) return json(200, QUOTA);
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { ...AUTH } });
    assert.equal(out.ok, true);
    assert.equal(quotaCalls, 1);
    assert.deepEqual(out.account.used, 2240 * 1024 * 1024);
  } finally {
    fake.restore();
  }

  const dead = installFake(routes((m, url) => {
    if (url.includes('/user/disk/')) return json(200, { resultCode: '200000401' });
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.probe({ auth: { ...AUTH } }), (e) => e instanceof LoginRequired && /移动云盘登录已失效/.test(e.message));
  } finally {
    dead.restore();
  }
});

test('登录失效码全表 → LoginRequired', async () => {
  for (const code of ['401', '403', '1809111401', '200000401', '200000413', '1909011501', '200050432', '1010010002', '200000415', '04000005', '01000003', '01000002', '04510001']) {
    const fake = installFake(routes((m, url) => {
      if (url.includes('/user/disk/quota/detail')) return json(200, { resultCode: code });
      return undefined;
    }));
    try {
      const { driver } = newDriver();
      await assert.rejects(driver.probe({ auth: { ...AUTH } }), LoginRequired);
    } finally {
      fake.restore();
    }
  }
});

test('分享解析：匿名 getOutLinkGeneral（请求体加密）→ 列表 → 提取码回填', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: 'https://yun.139.com/w/i/AbCdEf12', password: '', auth: null });
    assert.equal(out.share.title, '测试分享');
    assert.equal(out.share.metadata.linkId, 'AbCdEf12');
    assert.equal(out.share.metadata.password, '8888'); // general.passwd 回填
    const general = fake.urls('/IOutLink/getOutLinkGeneral')[0];
    assert.equal(general.options.headers.Authorization, undefined);
    assert.equal(general.options.headers['mcloud-sign'], undefined);
    assert.equal(general.options.headers['hcy-cool-flag'], '1');
    assert.equal(general.options.headers['x-huawei-channelsrc'], '10245500');
    assert.match(general.options.headers['User-Agent'], /Android 10/); // 分享接口用移动 UA，不走 UA 池
    const decrypted = JSON.parse(C139Protocol.decrypt(general.options.body));
    assert.deepEqual(decrypted, { getOutLinkGeneralReq: { linkID: 'AbCdEf12', isPasswd: 1, account: '' } }); // wenxi c139.dart:410-414
    const list = fake.urls('/IOutLink/getOutLinkInfoV6')[0];
    const listBody = JSON.parse(C139Protocol.decrypt(list.options.body)).getOutLinkInfoReq;
    assert.deepEqual(
      { ...listBody },
      { account: '', linkID: 'AbCdEf12', passwd: '8888', caSrt: 1, coSrt: 1, srtDr: 0, bNum: 1, pCaID: 'root', eNum: 200 },
    );
    assert.deepEqual(out.files.map((f) => [f.id, f.name, f.isDirectory, f.size]), [
      ['C1', '目录', true, 0],
      ['F1', 'a.mp4', false, 100],
    ]);
    assert.equal(out.files[1].thumbnailUrl, 'https://thumb/large');
    assert.equal(out.files[0].parentId, 'root');
  } finally {
    fake.restore();
  }
});

test('shareList：子目录 pCaID 透传', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://yun.139.com/w/i/AbCdEf12', password: '1234', auth: null });
    const listed = await driver.shareList({ share, parent: 'C1', auth: null });
    assert.equal(listed.files.length, 2);
    const body = JSON.parse(C139Protocol.decrypt(fake.urls('/IOutLink/getOutLinkInfoV6')[1].options.body)).getOutLinkInfoReq;
    assert.equal(body.pCaID, 'C1');
    assert.equal(body.passwd, '1234');
  } finally {
    fake.restore();
  }
});

test('个人盘列表：file/list 游标翻页', async () => {
  const fake = installFake(routes((m, url, options, index) => {
    if (url.includes('/hcy/file/list')) {
      if (index === 1) return json(200, { resultCode: '0', data: { items: [{ fileId: 'P1', name: 'p.mp4', size: 100, type: 'file' }], nextPageCursor: 'CUR1' } });
      return json(200, { resultCode: '0', data: { items: [{ fileId: 'P2', name: 'q.mp4', size: 50, type: 'file' }], nextPageCursor: 'null' } });
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: 'root', auth: { ...AUTH } });
    assert.deepEqual(out.files.map((f) => f.id), ['P1', 'P2']);
    const pages = fake.urls('/hcy/file/list');
    assert.deepEqual(JSON.parse(pages[0].options.body), {
      pageInfo: { pageSize: 100, pageCursor: null },
      orderBy: 'updated_at',
      orderDirection: 'DESC',
      parentFileId: 'root',
      imageThumbnailStyleList: ['Small', 'Large'],
    });
    assert.equal(JSON.parse(pages[1].options.body).pageInfo.pageCursor, 'CUR1');
    assert.ok(pages[0].options.headers.Authorization);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：getDownloadUrl + 下载头', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const listed = await driver.personalList({ parent: 'root', auth: { ...AUTH } });
    const out = await driver.personalFileUrl({ file: listed.files[0], auth: { ...AUTH } });
    const call = fake.urls('/hcy/file/getDownloadUrl')[0];
    assert.deepEqual(JSON.parse(call.options.body), { fileId: 'P1' });
    assert.equal(out.url, 'https://dl.yun.139.com/f');
    assert.equal(out.fileName, 'p.mp4');
    assert.equal(out.expectedSize, 100);
    assert.equal(out.cleanupToken, null);
    // 下载头是客户端 UA 本体（wenxi DownloadSpec.headers；UA 池只作用于接口请求）
    assert.equal(out.headers['User-Agent'], 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36');
    assert.equal(out.headers.Referer, 'https://yun.139.com/');
  } finally {
    fake.restore();
  }
});

test('分享取链：createOuterLinkBatchOprTask 转存 → 取直链', async () => {
  const fake = installFake(routes((m, url) => {
    if (url.includes('IBatchOprTask/createOuterLinkBatchOprTask')) return json(200, { resultCode: '0', data: { taskID: 'TT1' } });
    if (url.includes('IBatchOprTask/queryBatchOprTaskDetail')) {
      return json(200, {
        resultCode: '0',
        data: {
          batchOprTask: { taskStatus: '2', progress: 100 },
          contentList: { idRspInfo: [{ srcId: 'F1', rstId: 'N1', reason: '0' }] },
        },
      }); // wenxi c139.dart:1418-1455
    }
    if (url.includes('/hcy/file/list')) {
      return json(200, { resultCode: '0', data: { items: [{ fileId: 'N1', name: 'a.mp4', size: 100, type: 'file' }], nextPageCursor: 'null' } });
    }
    if (url.includes('/hcy/file/create')) return json(200, { resultCode: '0', data: { fileId: 'TMP1' } });
    if (url.includes('/hcy/file/getDownloadUrl')) return json(200, DOWNLOAD);
    if (url.includes('IOutLink/getOutLinkGeneral')) return json(200, GENERAL);
    if (url.includes('IOutLink/getOutLinkInfoV6')) return json(200, LIST_SHARE);
    return undefined;
  }));
  try {
    const { driver, staged } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://yun.139.com/w/i/AbCdEf12', password: '', auth: null });
    const out = await driver.shareFileUrl({ share, file: files[1], auth: { ...AUTH } });
    const create = fake.urls('/hcy/file/create')[0];
    assert.deepEqual(JSON.parse(create.options.body), {
      parentFileId: 'root',
      name: staged[0].args.name,
      description: '',
      type: 'folder',
      fileRenameMode: 'force_rename',
    });
    assert.match(staged[0].args.name, /^DsPlayer临时转存_[0-9a-f-]{36}$/);
    assert.equal(staged[0].drive, 'c139');
    const task = fake.urls('IBatchOprTask/createOuterLinkBatchOprTask')[0];
    const taskBody = JSON.parse(C139Protocol.decrypt(task.options.body));
    assert.equal(taskBody.createOuterLinkBatchOprTaskReq.msisdn, '13800138000');
    assert.deepEqual(taskBody.createOuterLinkBatchOprTaskReq.taskInfo, {
      contentInfoList: ['/F1'],
      catalogInfoList: [],
      newCatalogID: 'TMP1',
      linkID: 'AbCdEf12',
      newCatalogName: '文析助手转存',
      needPassword: true,
    });
    assert.deepEqual(taskBody.commonAccountInfo, { account: '13800138000', accountType: 1 });
    const query = fake.urls('IBatchOprTask/queryBatchOprTaskDetail')[0];
    const queryBody = JSON.parse(C139Protocol.decrypt(query.options.body)).queryBatchOprTaskDetailReq;
    assert.equal(queryBody.taskID, 'TT1');
    assert.equal(queryBody.msisdn, '13800138000');
    const download = fake.urls('/hcy/file/getDownloadUrl')[0];
    assert.equal(JSON.parse(download.options.body).fileId, 'N1');
    assert.equal(out.url, 'https://dl.yun.139.com/f');
    assert.equal(out.fileName, 'a.mp4');
    assert.equal(out.cleanupToken, 'tok1');
  } finally {
    fake.restore();
  }
});

test('分享取链：转存失败 → 立即清理（batchTrash + 轮询）', async () => {
  const fake = installFake(routes((m, url) => {
    if (url.includes('IBatchOprTask/createOuterLinkBatchOprTask')) return json(200, { resultCode: '500', desc: '转存失败' });
    if (url.includes('/hcy/file/create')) return json(200, { resultCode: '0', data: { fileId: 'TMP1' } });
    if (url.includes('/hcy/recyclebin/batchTrash')) return json(200, { resultCode: '0', data: { taskId: 'TK1' } }); // wenxi c139.dart:1325-1340
    if (url.includes('/hcy/task/get')) return json(200, { resultCode: '0', data: { taskInfo: { status: '2', progress: 100 }, batchFileResults: [] } });
    if (url.includes('IOutLink/getOutLinkGeneral')) return json(200, GENERAL);
    if (url.includes('IOutLink/getOutLinkInfoV6')) return json(200, LIST_SHARE);
    return undefined;
  }));
  try {
    const { driver, staged } = newDriver();
    const { share, files } = await driver.shareResolve({ url: 'https://yun.139.com/w/i/AbCdEf12', password: '', auth: null });
    await assert.rejects(driver.shareFileUrl({ share, file: files[1], auth: { ...AUTH } }), /转存失败/);
    assert.equal(staged.length, 1);
    const trash = fake.urls('/hcy/recyclebin/batchTrash')[0];
    assert.deepEqual(JSON.parse(trash.options.body), { fileIds: ['TMP1'] });
    assert.ok(fake.urls('/hcy/task/get')[0]);
  } finally {
    fake.restore();
  }
});

test('check：探针请求加密、可解加密/压缩响应、状态映射', async () => {
  // 有效（明文 JSON 响应）
  const ok = installFake(routes((m, url) => {
    if (url.includes('IOutLink/getOutLinkInfoV6')) return json(200, LIST_SHARE);
    return null;
  }));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://yun.139.com/w/i/AbCdEf12' } }), 'ok');
    const call = ok.urls('IOutLink/getOutLinkInfoV6')[0];
    assert.equal(call.method, 'POST');
    const body = JSON.parse(C139Protocol.decrypt(call.options.body)).getOutLinkInfoReq;
    assert.deepEqual({ ...body }, { account: '', linkID: 'AbCdEf12', passwd: '', caSrt: 1, coSrt: 1, srtDr: 0, bNum: 1, pCaID: 'root', eNum: 1 }); // wenxi probe:642-656
    assert.equal(call.options.headers['x-deviceinfo'], '||3|12.27.0|||||chrome 150.0.0.0|360X444|zh-cn|||');
    assert.equal(call.options.headers.Authorization, undefined);
  } finally {
    ok.restore();
  }

  // 加密 + gzip 响应（wenxi probe:668-672）
  const iv = Buffer.alloc(16, 3);
  const gzBody = require('node:zlib').gzipSync(Buffer.from(JSON.stringify({ resultCode: '0', data: { coLst: [{ coID: 'X1' }] } })));
  const envelope = Buffer.concat([iv, aesCbc(true, gzBody, Buffer.from('PVGDwmcvfs1uV3d1', 'utf8'), iv)]).toString('base64');
  const encrypted = installFake((m, url) => {
    if (url.includes('IOutLink/getOutLinkInfoV6')) return { status: 200, body: envelope };
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://yun.139.com/w/i/AbCdEf12' } }), 'ok');
  } finally {
    encrypted.restore();
  }

  // 需码：服务码 + 文案 → locked
  const locked = installFake((m, url) => {
    if (url.includes('IOutLink/getOutLinkInfoV6')) return json(200, { resultCode: '40100001', desc: '提取码错误' });
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://yun.139.com/w/i/AbCdEf12' } }), 'locked');
  } finally {
    locked.restore();
  }

  // 失效：分享不存在 → bad
  const bad = installFake((m, url) => {
    if (url.includes('IOutLink/getOutLinkInfoV6')) return json(200, { resultCode: '404001', desc: '分享不存在' });
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://yun.139.com/w/i/AbCdEf12' } }), 'bad');
  } finally {
    bad.restore();
  }
});

test('check：口令链接（linkCode）直接判 unsupported', async () => {
  const { driver } = newDriver();
  assert.equal(await driver.check({ item: { url: 'https://yun.139.com/shareweb/?linkCode=口令口令口令' } }), 'unsupported');
});

test('mobileShareId：各形态链接（wenxi links.dart:606-663）', () => {
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/w/i/AbCdEf_-9'), 'AbCdEf_-9');
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/shareweb/?linkCode=CMD123'), 'CMD123');
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/fm/i?query=value&linkID=LINK123'), 'LINK123');
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/w/SHORT12'), 'SHORT12');
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/w/shareweb'), null); // 保留页名不是 ID
  assert.equal(C139Driver.mobileShareId('https://caiyun.139.com/m/i?A1B2C3D4E5'), 'A1B2C3D4E5'); // /m/i 的裸 query
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/t/12345678'), '12345678'); // 兜底 8 位以上
  assert.equal(C139Driver.mobileShareId('https://yun.139.com/w/'), null);
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://yun.139.com/w/i/AbCdEf12'), 'AbCdEf12');
  assert.equal(driver.shareId('https://pan.baidu.com/s/x'), null);
});

test('登录：网页 Cookie → done；未完成 / 无效回 web step', async () => {
  const fake = installFake(routes());
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    const done = await driver.loginPoll({ input: { webResult: { cookies: COOKIE } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authorization, BASIC);
    assert.equal(done.credentials.userDomainId, 'UDOMAIN');
    assert.equal(done.account.name, '13800138000');
    assert.ok(done.credentials.browserUserAgent);
    // 未完成：缺 auth_token → 登录尚未完成
    const data2 = {};
    await driver.loginStart({ mode: 'web', input: {}, data: data2 });
    await assert.rejects(
      driver.loginPoll({ input: { webResult: { cookies: 'Os_SSo_Sid=A; RMKEY=B; ud_id=UD' } }, data: data2 }),
      (e) => e instanceof AppError && /移动云盘登录尚未完成/.test(e.message),
    );
    // 空采集 → 重发 web step
    const again = await driver.loginPoll({ input: {}, data });
    assert.equal(again.kind, 'web');
  } finally {
    fake.restore();
  }
});

test('家庭云：空间列表 → 根目录解析 → 内容列表 → 取链', async () => {
  const fake = installFake((m, url, options) => {
    if (url.includes('familyCloud-rebuild/cloudManage/v1.0/queryFamilyCloud')) {
      return json(200, { resultCode: '0', data: { familyCloudList: [{ cloudID: 'FAM1', cloudName: '我家' }], totalCount: '1' } }); // wenxi c139.dart:623-659
    }
    if (url.includes('familyCloud-rebuild/content/v1.2/queryContentList')) {
      const body = JSON.parse(options?.body ?? '{}');
      if (body.pageInfo.pageSize === 1) return json(200, { resultCode: '0', data: { path: 'root:/我家云盘' } });
      return json(200, {
        resultCode: '0',
        data: {
          // wenxi _checkFamilyPath 要求 path 以 /<catalogID> 结尾（c139.dart:703-713）
          path: body.catalogID === 'FC1' ? 'root:/我家云盘/FC1' : 'root:/我家云盘',
          cloudCatalogList: [{ catalogID: 'FC1', catalogName: '子目录', createTime: '2024' }],
          cloudContentList: [{ contentID: 'FD1', contentName: 'f.mp4', contentSize: '50', lastUpdateTime: '2024-01-03' }],
          totalCount: '2',
        },
      }); // wenxi c139.dart:755-823
    }
    if (url.includes('familyCloud-rebuild/content/v1.0/getFileDownLoadURL')) {
      return json(200, { resultCode: '0', data: { downloadURL: 'https://fam.dl/f' } });
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    // 空间列表（虚拟目录）
    const spaces = await driver.personalList({ parent: 'family', auth: { ...AUTH } });
    assert.equal(spaces.files[0].id, 'family:FAM1');
    assert.equal(spaces.files[0].name, '我家');
    assert.equal(spaces.files[0].isDirectory, true);
    // 根目录：先解析 rootPath
    const root = await driver.personalList({ parent: 'family:FAM1', auth: { ...AUTH } });
    assert.deepEqual(root.files.map((f) => f.name), ['子目录', 'f.mp4']);
    assert.match(root.files[1].token, /"family":true/);
    const familyBody = JSON.parse(fake.urls('queryContentList')[0].options.body);
    assert.equal(familyBody.commonAccountInfo.userDomainId, 'UDOMAIN'); // queryContentList 用 userDomain 形态（wenxi c139.dart:540-548）
    assert.equal(familyBody.cloudID, 'FAM1');
    assert.equal(familyBody.catalogType, 3);
    // 子目录：parent 携带 catalogID + rootPath
    const sub = await driver.personalList({ parent: `family:FAM1:FC1:${Buffer.from('root:/我家云盘').toString('base64url')}`, auth: { ...AUTH } });
    assert.deepEqual(sub.files.map((f) => f.name), ['子目录', 'f.mp4']);
    // 取链
    const out = await driver.personalFileUrl({ file: root.files[1], auth: { ...AUTH } });
    assert.equal(out.url, 'https://fam.dl/f');
    const dlBody = JSON.parse(fake.urls('getFileDownLoadURL')[0].options.body);
    assert.equal(dlBody.contentID, 'FD1');
    assert.equal(dlBody.path, 'root:/我家云盘');
    assert.deepEqual(dlBody.commonAccountInfo, { account: '13800138000', accountType: 1 }); // 取链走账号形态
  } finally {
    fake.restore();
  }
});
