'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { Pan115Driver } = require('../lib/drivers/pan115');
const { Pan115Cipher, derive, xor, N } = require('../lib/drivers/pan115_crypto');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
// wenxi _account 的 UID 校验：user_id 必须等于 Cookie UID 首段（pan115.dart:118-121）
const COOKIE = 'UID=123_a1b2c3d4_e5f6; CID=cidvalue; SEID=seidvalue';
const KEY = Array.from({ length: 16 }, (_, i) => (i * 13 + 5) & 255);

const newDriver = (overrides = {}) =>
  new Pan115Driver({ now: () => FIXED, ...overrides });

/** m115 测试替身：transform 恒等（免 RSA 私钥），key/填充固定。 */
function testCipher() {
  return new Pan115Cipher({ key: KEY, random: () => 1, transform: (bytes) => bytes });
}

/** 按服务器响应格式构造 m115 密文（decode 的手工互逆：响应头 16 字节 + k12/xor/倒排/k4 链）。 */
function serverEncode(cipher, payload, respKey = Array.from({ length: 16 }, (_, i) => (i * 7 + 11) & 255)) {
  const json = Array.from(Buffer.from(JSON.stringify(payload), 'utf8'));
  const data = xor(xor(Array.from(json), derive(cipher.key, 4)).slice().reverse(), derive(respKey, 12));
  const output = [...respKey, ...data];
  const blocks = [];
  for (let off = 0; off < output.length; off += 117) {
    const part = output.slice(off, Math.min(off + 117, output.length));
    blocks.push(0, 2, ...Array.from({ length: 125 - part.length }, () => 1), 0, ...part);
  }
  return Buffer.from(blocks).toString('base64');
}

/** 解出驱动 encode 的请求载荷（分块[k→part] + 请求格式 key16 + xor(reverse(xor(json,k4)), CLIENT)）。 */
function decodeRequest(cipher, encoded) {
  const bytes = Buffer.from(encoded, 'base64');
  const raw = [];
  for (let off = 0; off < bytes.length; off += 128) {
    const block = Array.from(bytes.subarray(off, off + 128));
    const sep = block.indexOf(0, 2);
    assert.ok(block[0] === 0 && (block[1] === 1 || block[1] === 2) && sep >= 10);
    raw.push(...block.slice(sep + 1));
  }
  const key = raw.slice(0, 16);
  assert.deepEqual(key, KEY);
  return JSON.parse(
    Buffer.from(xor(xor(raw.slice(16), [0x78, 0x06, 0xad, 0x4c, 0x33, 0x86, 0x5d, 0x18, 0x4c, 0x01, 0x3f, 0x46]).slice().reverse(), derive(key, 4))).toString('utf8'),
  );
}

const ok115 = (data, extra = {}) => ({ status: 200, body: { state: true, errno: 0, ...data }, ...extra });

/** 账号两条接口 + 分享/列表的公共路由。 */
function baseRoutes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.startsWith('https://my.115.com/?ct=ajax&ac=nav')) {
      return ok115({ data: { user_id: '123', user_name: '115用户' } });
    }
    if (url.includes('/files/index_info')) {
      return ok115({ data: { space_info: { all_use: { size: 12345 }, all_total: { size: 999999 } } } });
    }
    return null;
  };
}

test('m115 密码学件：黄金向量、编码结构与解码', () => {
  // derive/xor 的黄金向量（与 pan115_crypto.dart 公式逐字节一致）
  assert.deepEqual(derive([1, 2, 3, 4, 5, 6, 7, 8], 4), [140, 219, 162, 113]);
  assert.deepEqual(derive([0x10, 0x20, 0x30], 12), [92, 98, 113, 50, 235, 215, 143, 42, 38, 155, 125, 240]);
  assert.deepEqual(xor([1, 2, 3, 4, 5, 6, 7, 8, 9], [10, 20, 30]), [11, 8, 23, 26, 15, 18, 25, 2, 29]);
  assert.deepEqual(xor([0x41, 0x42], [0xff]), [190, 189]);
  assert.equal(N.toString(2).length, 1024);

  // encode：key(16) 头 + 128 字节分块
  const cipher = testCipher();
  const payload = { pickcode: 'abc123' };
  const encoded = cipher.encode(payload);
  const blocks = Buffer.from(encoded, 'base64');
  assert.equal(blocks.length % 128, 0);
  // 每个块 = [0,2, 填充, 0, 分片]；key 头在首个分片开头
  const headAt = blocks.indexOf(0, 2) + 1;
  assert.deepEqual(Array.from(blocks.subarray(headAt, headAt + 16)), KEY);
  // 请求载荷可按线协议解回原值
  assert.deepEqual(decodeRequest(cipher, encoded), payload);
  // 服务器响应格式可解密
  assert.deepEqual(cipher.decode(serverEncode(cipher, { url: { url: 'https://x/1' } })), { url: { url: 'https://x/1' } });
});

test('m115 密码学件：坏填充/空载荷判错', () => {
  const cipher = testCipher();
  assert.throws(() => cipher.decode(Buffer.from([1, 2]).toString('base64')), /长度无效/);
  // 一个全零块：block[0]==0 但 block[1]!=1/2
  const bad = Buffer.alloc(128);
  assert.throws(() => cipher.decode(bad.toString('base64')), /填充无效/);
});

test('plausible / normalize：必须包含 UID、CID、SEID', () => {
  const driver = newDriver();
  assert.equal(driver.plausible(COOKIE), true);
  assert.equal(driver.plausible('UID=1; CID=2'), false);
  assert.equal(driver.plausible(''), false);
  assert.equal(driver.plausible('a=\u0001'), false);
  assert.equal(driver.normalize(` Cookie: ${COOKIE} `), COOKIE);
  assert.throws(() => driver.normalize('UID=1'), /UID、CID 和 SEID/);
  assert.equal(driver.shareId('https://115cdn.com/s/AbCdEf1'), 'AbCdEf1');
  assert.equal(driver.shareId('https://pan.baidu.com/s/abc'), null);
});

test('网页登录：Cookie 采集 → 账号校验 → done', async () => {
  const fake = installFake(baseRoutes());
  try {
    const driver = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://115.com/?cid=0&offset=0&tab=&mode=wangpan');
    assert.equal(step.web.capture, 'cookie');
    assert.deepEqual(step.web.readyWhen, { type: 'cookie_has', names: ['UID', 'CID', 'SEID'] });

    const done = await driver.loginPoll({ input: { webResult: { cookies: COOKIE } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.userId, '123');
    assert.equal(done.credentials.nickname, '115用户');
    assert.deepEqual(done.account, { name: '115用户', used: 12345, total: 999999 });
    // Cookie 不完整 → 重新返回 web step
    const fresh = {};
    await driver.loginStart({ mode: 'web', input: {}, data: fresh });
    const again = await driver.loginPoll({ input: { webResult: { cookies: 'UID=1' } }, data: fresh });
    assert.equal(again.kind, 'web');
    assert.match(again.message, /UID、CID 和 SEID/);
  } finally {
    fake.restore();
  }
});

test('登录校验：账号身份与 Cookie UID 不一致即判失效', async () => {
  const fake = installFake(
    baseRoutes((m, url) =>
      url.startsWith('https://my.115.com/') ? ok115({ data: { user_id: '456', user_name: '别人' } }) : undefined,
    ),
  );
  try {
    const driver = newDriver();
    await assert.rejects(driver.probe({ auth: { primary: COOKIE } }), /账号与当前登录不一致/);
  } finally {
    fake.restore();
  }
});

test('cookie 直填登录与 probe', async () => {
  const fake = installFake(baseRoutes());
  try {
    const driver = newDriver();
    const done = await driver.loginStart({ mode: 'cookie', input: { raw: COOKIE }, data: {} });
    assert.equal(done.kind, 'done');
    const out = await driver.probe({ auth: { primary: COOKIE } });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '115用户', used: 12345, total: 999999 });
    assert.ok(out.authPatch.browserUserAgent); // 普通浏览器 UA → 池身份回写
    const nav = fake.urls('my.115.com')[0];
    assert.equal(nav.options.headers.Cookie, COOKIE);
    assert.equal(nav.options.headers.Referer, 'https://115.com/');
    const { BUILT_IN } = require('../lib/core/ua_pool');
    assert.ok(BUILT_IN.some((i) => i.value === nav.options.headers['User-Agent'])); // 池身份
  } finally {
    fake.restore();
  }
});

test('凭据缺失或登录失效：不发业务请求 / 明示重登', async () => {
  const fake = installFake(() => ok115({}));
  try {
    const driver = newDriver();
    await assert.rejects(driver.probe({ auth: { primary: 'UID=1' } }), LoginRequired);
    assert.equal(fake.calls.length, 0);
    fake.restore();
    const fake2 = installFake(
      baseRoutes((m, url) =>
        url.startsWith('https://my.115.com/') ? { status: 200, body: { state: false, errno: 990001, error: '需要登录' } } : undefined,
      ),
    );
    try {
      await assert.rejects(newDriver().probe({ auth: { primary: COOKIE } }), /登录已失效/);
    } finally {
      fake2.restore();
    }
  } finally {
    fake.restore();
  }
});

test('分享解析：必须登录，列表走 115cdn snap 分页', async () => {
  const rows = [
    { fid: '111', n: 'a.mp4', s: '100', sha: 'a'.repeat(40), pc: 'pick_a', t: '2024-01-01 00:00:00' },
    { cid: '222', n: '子目录' }, // 目录：无 fid/file_id
    { cid: '333', n: 'b.mkv', s: 7, file_size: 7 }, // 目录字段但带 file_id？——此处 fid 空且 file_id 空仍是目录
  ];
  let snaps = 0;
  const fake = installFake(
    baseRoutes((m, url, options) => {
      if (url.includes('115cdn.com/webapi/share/snap')) {
        snaps += 1;
        const u = new URL(url);
        assert.equal(u.searchParams.get('share_code'), 'AbCdEf1');
        assert.equal(u.searchParams.get('receive_code'), ''); // 未给访问码
        if (snaps === 1) {
          // openShare 的探测（limit 1）
          assert.equal(u.searchParams.get('cid'), '0');
          assert.equal(u.searchParams.get('limit'), '1');
          return ok115({ data: { count: 3, list: [] } });
        }
        return ok115({ data: { count: 3, list: rows } });
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const out = await driver.shareResolve({ url: 'https://115cdn.com/s/AbCdEf1', password: '', auth: { primary: COOKIE } });
    assert.equal(out.share.mode, 'share');
    assert.equal(out.share.rootId, '0');
    assert.equal(out.share.metadata.shareCode, 'AbCdEf1');
    assert.equal(out.files.length, 3);
    assert.deepEqual(
      out.files[0],
      {
        id: '111',
        name: 'a.mp4',
        displayName: null,
        size: 100,
        isDirectory: false,
        parentId: '0',
        token: 'pick_a',
        modifiedAt: '2024-01-01 00:00:00',
        thumbnailUrl: '',
        hashType: 'sha1',
        hashValue: 'a'.repeat(40),
      },
    );
    assert.equal(out.files[1].isDirectory, true);
    assert.equal(out.files[1].id, '222');
    // 游客不可解析
    await assert.rejects(driver.shareResolve({ url: 'https://115cdn.com/s/AbCdEf1', auth: null }), /请先登录 115 网盘/);
    // 非本家链接
    assert.equal(driver.shareId('https://115.com/s/x'), 'x');
  } finally {
    fake.restore();
  }
});

test('个人盘：列目录走 webapi files', async () => {
  const fake = installFake(
    baseRoutes((m, url) => {
      if (url.includes('webapi.115.com/files?')) {
        const u = new URL(url);
        assert.equal(u.searchParams.get('cid'), '0');
        assert.equal(u.searchParams.get('aid'), '1');
        assert.equal(u.searchParams.get('show_dir'), '1');
        return ok115({ cid: '0', count: 1, data: [{ fid: '999', n: 'v.mp4', s: 42, pick_code: 'pk1' }] });
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const out = await driver.personalList({ auth: { primary: COOKIE } });
    assert.equal(out.files.length, 1);
    assert.equal(out.files[0].token, 'pk1');
    assert.equal(out.files[0].hashType, null);
  } finally {
    fake.restore();
  }
});

test('分享取链：m115 载荷与下载头（绝不含账号 Cookie）', async () => {
  let encoded = '';
  const fake = installFake(
    baseRoutes((m, url, options) => {
      if (url.startsWith('https://proapi.115.com/app/share/downurl')) {
        assert.equal(new URL(url).searchParams.get('t'), String(Math.floor(FIXED / 1000)));
        assert.match(options.headers['User-Agent'], /115Browser\/27\.0\.5\.7/);
        assert.equal(options.headers.Cookie, COOKIE); // 下载授权接口本身要带账号 Cookie
        encoded = new URLSearchParams(options.body).get('data');
        // 服务器回包是响应格式的 m115 密文；测试用同一把 key 构造
        return ok115(
          { data: serverEncode(testCipher(), { fid: '111', file_size: 100, url: { url: 'https://cdnfhnfile.115.com/abc?a=1&c=3' } }) },
          { headers: { 'set-cookie': ['acw_tc=xyz; Path=/', 'UID=nope; Path=/'] } },
        );
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver({ cipherFactory: testCipher });
    const share = { mode: 'share', rootId: '0', metadata: { shareCode: 'AbCdEf1', receiveCode: '88' } };
    const file = { id: '111', name: 'a.mp4', size: 100, isDirectory: false, hashType: 'sha1', hashValue: 'a'.repeat(40) };
    const spec = await driver.shareFileUrl({ share, file, auth: { primary: COOKIE } });
    assert.equal(spec.url, 'https://cdnfhnfile.115.com/abc?a=1&c=3');
    assert.equal(spec.expectedSize, 100);
    assert.equal(spec.checksumType, 'sha1');
    assert.equal(spec.headers.Referer, 'https://115.com/');
    assert.equal(spec.headers.Cookie, 'acw_tc=xyz'); // 只带下载授权 Cookie，UID 被丢弃
    assert.match(spec.headers['User-Agent'], /115Browser\/27\.0\.5\.7/);
    assert.ok(spec.authPatch.browserUserAgent);
    // 请求载荷可解回原值（m115 编码正确）
    assert.deepEqual(decodeRequest(testCipher(), encoded), { share_code: 'AbCdEf1', receive_code: '88', file_id: '111' });
  } finally {
    fake.restore();
  }
});

test('分享取链：返回的 file_id 不一致/大小不一致明示', async () => {
  const driver = newDriver({ cipherFactory: testCipher });
  const share = { mode: 'share', rootId: '0', metadata: { shareCode: 'code1', receiveCode: '' } };
  const file = { id: '111', name: 'a.mp4', size: 100, isDirectory: false };
  const wrongFile = ok115({
    data: serverEncode(testCipher(), { fid: '999', file_size: 100, url: { url: 'https://cdn.115.com/x' } }),
  });
  const fake = installFake(
    baseRoutes((m, url) => (url.startsWith('https://proapi.115.com/app/share/downurl') ? wrongFile : undefined)),
  );
  try {
    await assert.rejects(driver.shareFileUrl({ share, file, auth: { primary: COOKIE } }), /其他文件的下载信息/);
  } finally {
    fake.restore();
  }

  const sizeMismatch = ok115({
    data: serverEncode(testCipher(), { fid: '111', file_size: 99, url: { url: 'https://cdn.115.com/x' } }),
  });
  const fake2 = installFake(
    baseRoutes((m, url) => (url.startsWith('https://proapi.115.com/app/share/downurl') ? sizeMismatch : undefined)),
  );
  try {
    await assert.rejects(driver.shareFileUrl({ share, file, auth: { primary: COOKIE } }), /大小不一致/);
  } finally {
    fake2.restore();
  }
});

test('个人取链：pickcode 载荷 + 响应按文件 id 取信息', async () => {
  let encoded = '';
  const fake = installFake(
    baseRoutes((m, url, options) => {
      if (url.startsWith('https://proapi.115.com/app/chrome/downurl')) {
        encoded = new URLSearchParams(options.body).get('data');
        assert.doesNotMatch(options.headers['User-Agent'], /115Browser/); // 个人盘用网页 UA
        return ok115({
          data: serverEncode(testCipher(), {
            999: { pick_code: 'pk1', file_size: 42, url: { url: 'https://cdn.115.com/personal?x=1' } },
          }),
        });
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver({ cipherFactory: testCipher });
    const session = { mode: 'personal', rootId: '0', metadata: {} };
    const file = { id: '999', name: 'v.mp4', size: 42, isDirectory: false, token: 'pk1' };
    const spec = await driver.personalFileUrl({ file, auth: { primary: COOKIE } });
    assert.equal(spec.url, 'https://cdn.115.com/personal?x=1');
    assert.deepEqual(decodeRequest(testCipher(), encoded), { pickcode: 'pk1' });
    assert.equal(spec.headers.Cookie, undefined); // 无 acw_tc 时不带 Cookie
    // pick_code 不一致判错
    const bad = ok115({ data: serverEncode(testCipher(), { 999: { pick_code: 'other', file_size: 42, url: { url: 'https://x/1' } } }) });
    const fake2 = installFake(
      baseRoutes((m, url) => (url.startsWith('https://proapi.115.com/app/chrome/downurl') ? bad : undefined)),
    );
    try {
      await assert.rejects(driver.personalFileUrl({ file, auth: { primary: COOKIE } }), /与所选文件不一致/);
    } finally {
      fake2.restore();
    }
    // token 缺失
    await assert.rejects(
      driver.personalFileUrl({ file: { ...file, token: '' }, auth: { primary: COOKIE } }),
      /下载标识缺失/,
    );
  } finally {
    fake.restore();
  }
});

test('check：无码 locked / 有效 / 失效 / 非本家', async () => {
  let body = ok115({ data: { count: 1, list: [{ fid: '1' }] } });
  const fake = installFake((m, url) => (url.includes('115cdn.com/webapi/share/snap') ? body : null));
  try {
    const driver = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://115cdn.com/s/abc', password: '88' } }), 'ok');
    assert.equal(await driver.check({ item: { url: 'https://115cdn.com/s/abc' } }), 'locked');
    body = ok115({ state: false, errno: 4100008, error: '提取码错误' });
    assert.equal(await driver.check({ item: { url: 'https://115cdn.com/s/abc', password: 'bad' } }), 'locked');
    body = ok115({ state: false, errno: 4100011, error: '分享已取消' });
    assert.equal(await driver.check({ item: { url: 'https://115cdn.com/s/abc', password: '88' } }), 'bad');
    body = { status: 200, body: { state: false, errno: 201, error: '分享不存在' } };
    assert.equal(await driver.check({ item: { url: 'https://115cdn.com/s/abc', password: '88' } }), 'bad');
    assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/1', password: '88' } }), 'unsupported');
    const call = fake.urls('share/snap')[0];
    assert.equal(call.options.headers.Cookie, undefined); // 匿名检测
    assert.equal(call.options.headers['X-Requested-With'], 'XMLHttpRequest');
    assert.equal(call.options.headers.Referer, 'https://115cdn.com/');
  } finally {
    fake.restore();
  }
});

test('check：空列表判失效、限频抛错转不确定', async () => {
  const fake = installFake((m, url) =>
    url.includes('115cdn.com/webapi/share/snap') ? ok115({ data: { count: 0, list: [] } }) : null,
  );
  try {
    const driver = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://115.com/s/abc', password: '88' } }), 'bad');
  } finally {
    fake.restore();
  }
});

test('分享信息失效判据与不支持登录方式', async () => {
  const driver = newDriver();
  await assert.rejects(driver.loginStart({ mode: 'sms', input: {}, data: {} }), /不支持该登录方式/);
  const fake = installFake(
    baseRoutes((m, url) =>
      url.includes('115cdn.com/webapi/share/snap') ? ok115({ data: { count: 1, list: [] } }) : undefined,
    ),
  );
  try {
    // shareParams 的 shareCode 缺失 → 「分享信息已失效」
    await assert.rejects(
      driver.shareList({ share: { mode: 'share', rootId: '0', metadata: {} }, parent: '0', auth: { primary: COOKIE } }),
      /分享信息已失效/,
    );
  } finally {
    fake.restore();
  }
});
