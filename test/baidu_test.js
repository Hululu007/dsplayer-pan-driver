'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { BaiduDriver } = require('../lib/drivers/baidu');
const { LoginRequired } = require('../lib/core/errors');
const { canonical } = require('../lib/drivers/index');
const crypto = require('../lib/core/crypto');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const WEB = 'https://pan.baidu.com';
const COOKIE = 'BDUSS=abc123; STOKEN=t0k3n';
const DEVICE = `${'A'.repeat(32)}|0`;
const AUTH = { primary: COOKIE, appId: '250528', installationDevice: DEVICE, nickname: '百度用户' };
const SHARE_URL = 'https://pan.baidu.com/s/1abcDEF';
const SHARE_ID = 'abcDEF';

const newDriver = (overrides = {}) => {
  /** @type {any[]} */
  const staged = [];
  /** @type {any[]} */
  const executed = [];
  const driver = new BaiduDriver({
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

/** 逐个断言百度 query 串里的参数。 */
function paramsOf(url) {
  return Object.fromEntries(new URL(url).searchParams.entries());
}

// ───────── 基础 ─────────

test('canonical：baidu 类型名已在集成别名表', () => {
  assert.equal(canonical('baidu'), 'baidu');
});

test('plausible / normalize：Cookie 必须含非空 BDUSS', () => {
  const { driver } = newDriver();
  assert.equal(driver.plausible('BDUSS=abc; STOKEN=t'), true);
  assert.equal(driver.plausible('STOKEN=t'), false);
  assert.equal(driver.plausible('BDUSS='), false);
  assert.equal(driver.normalize(' Cookie: BDUSS=abc; STOKEN=t '), 'BDUSS=abc; STOKEN=t');
  assert.throws(() => driver.normalize('STOKEN=t'), /Cookie 需包含非空的 BDUSS/);
});

test('shareId：surl query 与 /s/1xxx 路径两种形态', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://pan.baidu.com/s/1abcDEF?pwd=1234'), 'abcDEF');
  assert.equal(driver.shareId('https://pan.baidu.com/share/init?surl=abcXYZ'), 'abcXYZ');
  assert.equal(driver.shareId('https://pan.baidu.com/s/1abcDEF#/share/detail'), 'abcDEF');
  assert.equal(driver.shareId('https://www.alipan.com/s/x'), null);
  assert.equal(driver.shareId('not a url'), null);
});

// ───────── probe ─────────

test('probe：容量 + 昵称 + 真实列目录校验，SAPI 参数照协议', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/api/list`)) {
      const q = paramsOf(url);
      assert.equal(q.app_id, '250528');
      assert.equal(q.clienttype, '1');
      assert.equal(q.version, '13.15.4');
      assert.equal(q.channel, '');
      assert.equal(q.bdstoken, crypto.md5('abc123'), 'CSRF = MD5(BDUSS)');
      assert.equal(q.devuid, DEVICE);
      assert.equal(q.cuid, DEVICE);
      assert.equal(q.apn_id, '0_0');
      assert.equal(q.queryfree, '2');
      assert.equal(q.start, '0');
      assert.equal(q.limit, '100');
      assert.equal(q.dir, '/');
      assert.match(options.headers['User-Agent'], /^netdisk;13\.15\.4;AsterLink;android-android;13;/);
      return {
        status: 200,
        body: {
          errno: 0,
          list: [{ fs_id: '177', path: '/a.mp4', server_filename: 'a.mp4', size: 10, isdir: 0, server_mtime: '1700', thumbs: { url3: 't3', url2: 't2' } }],
        },
      };
    }
    if (url.startsWith(`${WEB}/api/quota`)) {
      assert.equal(paramsOf(url).checkrecycle, '1');
      return { status: 200, body: { errno: 0, used: '100', total: '1000' } };
    }
    if (url.startsWith(`${WEB}/rest/2.0/xpan/nas`)) {
      assert.equal(paramsOf(url).method, 'uinfo');
      return { status: 200, body: { errno: 0, uk: '123', netdisk_name: '网盘认证名' } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '网盘认证名', used: 100, total: 1000 });
    assert.deepEqual(out.authPatch, {}, '安装身份已在凭据里时不回补丁');
    assert.deepEqual(out.files ?? [], []);
  } finally {
    fake.restore();
  }
});

test('probe：未绑定安装身份时生成并随 authPatch 持久化', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/api/list`)) return { status: 200, body: { errno: 0, list: [] } };
    if (url.startsWith(`${WEB}/api/quota`)) return { status: 200, body: { errno: 0, used: '1', total: '2' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: { primary: COOKIE } });
    assert.match(out.authPatch.installationDevice, /^[A-F0-9]{32}\|0$/);
    const q = paramsOf(fake.urls('/api/list')[0].url);
    assert.equal(q.devuid, out.authPatch.installationDevice);
  } finally {
    fake.restore();
  }
});

test('probe：昵称接口失败不影响账号；列目录 -6 判定登录失效', async () => {
  let listBody = { status: 200, body: { errno: 0, list: [] } };
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/api/list`)) return listBody;
    if (url.startsWith(`${WEB}/api/quota`)) return { status: 200, body: { errno: 0, used: '1', total: '2' } };
    if (url.startsWith(`${WEB}/rest/2.0/xpan/nas`)) return { status: 200, body: { errno: -6 } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: AUTH });
    // wenxi authenticate 的兜底分支：account() 整体失败（含昵称接口 -6）时只保留昵称
    assert.deepEqual(out.account, { name: '百度用户' }, '昵称接口不可用时回落凭据昵称');
    listBody = { status: 200, body: { errno: -6 } };
    const { driver: driver2 } = newDriver();
    await assert.rejects(driver2.probe({ auth: AUTH }), LoginRequired);
  } finally {
    fake.restore();
  }
});

// ───────── 分享解析与列目录（匿名） ─────────

test('shareResolve：带提取码时先 verify 换 randsk，BDCLND 进 Cookie', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/share/verify`)) {
      assert.equal(paramsOf(url).surl, SHARE_ID);
      assert.equal(options.headers.Referer, `${WEB}/s/1${SHARE_ID}`);
      assert.match(options.headers['User-Agent'], /Chrome\/124/);
      const form = new URLSearchParams(options.body);
      assert.equal(form.get('pwd'), 'ab12');
      assert.equal(form.get('vcode'), '');
      return { status: 200, body: { errno: 0, randsk: 'R%2FsK' } };
    }
    if (url.startsWith(`${WEB}/rest/2.0/xpan/share`)) {
      const q = paramsOf(url);
      assert.equal(q.method, 'list');
      assert.equal(q.shorturl, SHARE_ID);
      assert.equal(q.root, '1');
      assert.equal(q.sekey, 'R/sK', 'sekey 解码后上链');
      assert.equal(options.headers.Cookie, 'BDCLND=R%2FsK', '匿名分享只带 BDCLND');
      return {
        status: 200,
        body: {
          errno: 0,
          title: '分享标题',
          share_id: '123456',
          uk: '456789',
          list: [{ fs_id: '177', path: '/a.mp4', server_filename: 'a.mp4', size: 10, isdir: 0, server_mtime: '1700' }],
        },
      };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: `${SHARE_URL}?pwd=ab12`, password: '', auth: null });
    assert.equal(out.share.title, '分享标题');
    assert.equal(out.share.metadata.shortId, SHARE_ID);
    assert.equal(out.share.metadata.sekey, 'R%2FsK');
    assert.equal(out.share.metadata.shareId, '123456');
    assert.equal(out.share.metadata.uk, '456789');
    assert.equal(out.share.metadata.baiduShareRoute, 'account');
    assert.deepEqual(out.files[0], {
      id: '177',
      name: 'a.mp4',
      displayName: null,
      size: 10,
      isDirectory: false,
      parentId: '/',
      token: '/a.mp4',
      modifiedAt: '1700',
      thumbnailUrl: '',
      hashType: null,
      hashValue: null,
    });
  } finally {
    fake.restore();
  }
});

test('shareList：子目录翻页 root=0 dir=参数', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/rest/2.0/xpan/share`)) {
      const q = paramsOf(url);
      if (q.page === '1') {
        assert.equal(q.root, '0');
        assert.equal(q.dir, '/sub');
        return { status: 200, body: { errno: 0, share_id: '1', uk: '2', list: Array.from({ length: 100 }, (_, i) => ({ fs_id: String(i), path: `/f${i}`, server_filename: `f${i}`, size: 1, isdir: 0, server_mtime: '1' })) } };
      }
      assert.equal(q.page, '2');
      assert.equal(q.root, '0');
      assert.equal(q.dir, '/sub');
      return { status: 200, body: { errno: 0, list: [{ fs_id: '999', path: '/sub/x', server_filename: 'x', size: 2, isdir: 0, server_mtime: '2' }] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareList({
      share: { mode: 'share', rootId: '/', metadata: { shortId: SHARE_ID, sekey: '', shareId: '1', uk: '2', cookie: '' } },
      parent: '/sub',
      auth: null,
    });
    assert.equal(out.files.length, 101, '满页继续翻页');
    assert.equal(out.files.at(-1).id, '999');
  } finally {
    fake.restore();
  }
});

// ───────── check（匿名探针） ─────────

test('check：有效 / 需码 / 失效 / 非本家链接，绝不带账号 Cookie', async () => {
  let listBody = { errno: 0, list: [{ fs_id: '177' }] };
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/share/verify`)) return { status: 200, body: { errno: 0, randsk: 'RSK' } };
    if (url.startsWith(`${WEB}/share/list`)) {
      assert.ok(options.headers.Cookie === undefined || options.headers.Cookie === 'BDCLND=RSK', '探针只带 BDCLND，不带账号 Cookie');
      assert.equal(paramsOf(url).shorturl, SHARE_ID);
      return { status: 200, body: listBody };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: SHARE_URL, password: 'ab12' } }), 'ok');
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'ok', '无提取码也能列根目录');
    listBody = { errno: -9, errmsg: 'file not exist' };
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'locked', 'wenxi 探针把 -9 视为需码');
    listBody = { errno: -12 };
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'locked');
    listBody = { errno: 0, list: [] };
    assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'bad', '空列表判失效');
    assert.equal(await driver.check({ item: { url: 'https://www.alipan.com/s/x' } }), 'unsupported');
  } finally {
    fake.restore();
  }
});

// ───────── 分享播放（DLNA 路线） ─────────

const SHARE_SESSION = {
  mode: 'share',
  rootId: '/',
  metadata: { baiduShareRoute: 'account', shortId: SHARE_ID, sekey: 'SE%2FK', shareId: '123456', uk: '456789', cookie: '' },
  sourceLink: { url: SHARE_URL, shareId: SHARE_ID, passcode: 'ab12' },
};

test('分享视频播放：取 UID → DLNA 签名取链 → 探测确认', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/share/verify`)) {
      // wenxi playback 在带提取码的会话上会重新 verify 换新 randsk
      assert.equal(paramsOf(url).surl, SHARE_ID);
      return { status: 200, body: { errno: 0, randsk: 'SE%2FK' } };
    }
    if (url.startsWith('https://mbd.baidu.com/userx/v1/info/get')) {
      assert.equal(paramsOf(url).appname, 'baiduboxapp');
      assert.equal(options.headers['User-Agent'], require('../lib/drivers/baidu_protocol').BaiduPlaybackClient.WEB_USER_AGENT);
      return { status: 200, body: { errno: 0, data: { fields: { uid: '998877' } } } };
    }
    if (url.startsWith(`${WEB}/share/list`)) {
      const q = paramsOf(url);
      assert.equal(q.shareid, '123456');
      assert.equal(q.uk, '456789');
      assert.equal(q.fid, '177');
      assert.equal(q.sekey, 'SE/K');
      assert.equal(q.devuid, '73CED981D0F186D12BC18CAE1684FFD5|VSRCQTF6W');
      assert.equal(q.version, '11.30.2');
      assert.match(q.rand, /^[0-9a-f]{40}$/, 'rand = sha1(sha1(bduss)+uid+盐+time+设备+版本+盐)');
      assert.match(options.headers['User-Agent'], /^netdisk;P2SP;/);
      return { status: 200, body: { errno: 0, list: [{ fs_id: '177', dlink: 'https://d.pcs.baidu.com/file/x?ticket=t' }] } };
    }
    if (url === 'https://d.pcs.baidu.com/file/x?ticket=t') {
      return { status: 302, body: '', headers: { location: ['https://d.pcs.baidu.com/file/redir'] } };
    }
    if (url === 'https://d.pcs.baidu.com/file/redir') {
      assert.equal(options.headers['User-Agent'], 'netdisk;P2SP;2.2.91.136;android-android;');
      return { status: 206, body: 'x', headers: { 'content-range': ['bytes 0-1023/2000'], 'content-length': ['1024'] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const spec = await driver.shareFileUrl({
      share: SHARE_SESSION,
      file: { id: '177', name: 'a.mp4', isDirectory: false, size: 2000, token: '/a.mp4' },
      auth: AUTH,
      forPlayback: true,
    });
    assert.equal(spec.url, 'https://d.pcs.baidu.com/file/x?ticket=t', '保留原始签名派发地址');
    assert.equal(spec.expectedSize, 2000);
    assert.equal(spec.guestDownload, false);
    assert.match(spec.headers['User-Agent'], /^netdisk;P2SP;/);
  } finally {
    fake.restore();
  }
});

test('分享视频缺 BDUSS：明示需要登录', async () => {
  const { driver } = newDriver();
  await assert.rejects(
    driver.shareFileUrl({
      share: SHARE_SESSION,
      file: { id: '177', name: 'a.mp4', isDirectory: false, size: 1 },
      auth: { primary: 'STOKEN=x' },
      forPlayback: true,
    }),
    LoginRequired,
  );
});

// ───────── 分享下载（转存 + SAPI 取链） ─────────

/** SAPI 全链路路由：uinfo → SAPI 身份 → 激活上报 → locatedownload。 */
function sapiRoutes(secret, { vip = '1', locatedBody, uid = '556660', path = '/docs/doc.pdf' } = {}) {
  return (method, url, options) => {
    if (url.startsWith(`${WEB}/rest/2.0/xpan/nas`)) {
      const q = paramsOf(url);
      if (q.method === 'uinfo') return { status: 200, body: { errno: 0, uk: '999', vip_type: vip } };
    }
    if (url === 'https://passport.baidu.com/v2/sapi/center/getuinfo') {
      const form = new URLSearchParams(options.body);
      assert.equal(form.get('client'), 'android');
      assert.equal(form.get('tpl'), 'netdisk');
      assert.equal(form.get('sdk_version'), '9.0.0.0.3');
      assert.equal(form.get('bduss'), 'abc123');
      assert.equal(form.get('clientid'), DEVICE);
      assert.match(options.headers['User-Agent'], /^tpl:netdisk;android_sapi_v9\.0\.0\.0\.3$/);
      // sig = MD5(排序后的表单（不含 sig 本身）&sign_key)
      const without = new URLSearchParams(options.body);
      without.delete('sig');
      assert.equal(form.get('sig'), crypto.md5(`${sortedFormOf(without)}&sign_key=0c2d71b9d3aee3947c59a7480df05e85`), 'sig = MD5(排序表单&sign_key)');
      return { status: 200, body: { errno: 0, uid } };
    }
    if (url.startsWith(`${WEB}/api/report/user`)) {
      const q = paramsOf(url);
      assert.equal(q.action, 'ANDROID_ACTIVE_FRONTDESK');
      assert.equal(q.vip, vip);
      assert.match(q.channel, /^android_13_AsterLink_bd-netdisk_1$/);
      const encrypted = crypto.rc4(uid, Buffer.from(secret, 'utf8')).toString('base64');
      return { status: 200, body: { errno: 0, uinfo: encrypted } };
    }
    if (url.startsWith('https://d.pcs.baidu.com/rest/2.0/pcs/file')) {
      const q = paramsOf(url);
      if (q.method === 'locatedownload') {
        assert.equal(q.path, path);
        assert.equal(q.use, '1');
        assert.equal(q.vip, vip);
        assert.match(q.rand, /^[0-9a-f]{40}$/);
        assert.match(options.headers['User-Agent'], /^netdisk;13\.15\.4;/);
        return locatedBody ?? {
          status: 200,
          body: {
            errno: 0,
            urls: [
              { url: 'https://d.pcs.baidu.com/file/https-ok', encrypt: '1' },
              { url: 'http://d.pcs.baidu.com/file/http-fallback', encrypt: '0' },
              { url: 'https://d.pcs.baidu.com/file/final', encrypt: '0' },
            ],
          },
        };
      }
    }
    return null;
  };
}

function sortedFormOf(searchParams) {
  const data = {};
  for (const [k, v] of searchParams.entries()) data[k] = v;
  return require('../lib/core/json')
    .form(Object.fromEntries(Object.keys(data).sort().map((k) => [k, data[k]])))
    .replaceAll('%7E', '~');
}

test('分享下载：建临时目录 → 登记清理 → 转存 → 确认 → SAPI 取链', async () => {
  let transferPath = '';
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/rest/2.0/xpan/nas`)) {
      const q = paramsOf(url);
      if (q.method === 'uinfo') return { status: 200, body: { errno: 0, uk: '999', vip_type: '1' } };
    }
    if (url.startsWith(`${WEB}/api/create`)) {
      const q = paramsOf(url);
      const form = new URLSearchParams(options.body);
      assert.equal(q.a, 'commit');
      const path = form.get('path');
      if (path === '/DsPlayer临时转存') return { status: 200, body: { errno: 0, fs_id: '1' } };
      assert.match(path, /^\/DsPlayer临时转存\/tr_[0-9a-f-]{36}$/);
      transferPath = path;
      return { status: 200, body: { errno: 0, fs_id: '888' } };
    }
    if (url.startsWith(`${WEB}/share/transfer`)) {
      const q = paramsOf(url);
      assert.equal(q.shareid, '123456');
      assert.equal(q.from, '456789');
      assert.equal(q.sekey, 'SE/K');
      assert.equal(q.ondup, 'newcopy');
      const form = new URLSearchParams(options.body);
      assert.equal(form.get('fsidlist'), JSON.stringify(['177']));
      assert.equal(form.get('force'), '1');
      assert.equal(options.headers.Origin, WEB);
      assert.equal(options.headers.Referer, `${WEB}/s/`);
      assert.ok(options.headers.Cookie.includes('BDCLND='), '转存请求带分享 BDCLND');
      return { status: 200, body: { errno: 0, extra: { list: [{ to: `${transferPath}/doc.pdf`, to_fs_id: '900' }] } } };
    }
    if (url.startsWith(`${WEB}/api/list`)) {
      const q = paramsOf(url);
      assert.equal(q.dir, transferPath, '确认转存可见：列临时目录');
      return {
        status: 200,
        body: {
          errno: 0,
          list: [{ fs_id: '900', path: `${transferPath}/doc.pdf`, server_filename: 'doc.pdf', size: 100, isdir: 0, server_mtime: '9' }],
        },
      };
    }
    const hit = sapiRoutes('SECRETS', { path: transferPath ? `${transferPath}/doc.pdf` : '/docs/doc.pdf' })(method, url, options);
    if (hit) return hit;
    return null;
  });
  try {
    const { driver, staged } = newDriver();
    const spec = await driver.shareFileUrl({
      share: SHARE_SESSION,
      file: { id: '177', name: 'doc.pdf', isDirectory: false, size: 100, token: '/docs/doc.pdf' },
      auth: AUTH,
      forPlayback: false,
    });
    assert.equal(spec.url, 'https://d.pcs.baidu.com/file/final', '跳过 encrypt≠0，取 https 直链');
    assert.equal(spec.expectedSize, 100);
    assert.equal(spec.cleanupToken, 'tok1');
    assert.equal(spec.guestDownload, false);
    assert.match(spec.headers['User-Agent'], /^netdisk;13\.15\.4;/);
    assert.equal(spec.headers.Referer, `${WEB}/`);
    assert.equal(spec.headers['Content-Transfer-Encoding'], 'binary');
    assert.equal(staged.length, 1);
    assert.equal(staged[0].drive, 'baidu');
    assert.match(staged[0].args.directory, /^\/DsPlayer临时转存\/tr_[0-9a-f-]{36}$/);
    assert.equal(staged[0].args.credential.primary, COOKIE, '清理记录固化凭据快照');
    // rand 组装核对：sha1(sha1(bduss)+uid+secret+stamp+id)
    const located = fake.urls('locatedownload')[0];
    const q = paramsOf(located.url);
    const expectedRand = crypto.sha1(`${crypto.sha1('abc123')}556660SECRETS${q.time}${DEVICE}`);
    assert.equal(q.rand, expectedRand);
  } finally {
    fake.restore();
  }
});

test('转存失败：立即清理临时目录并透出错误', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/rest/2.0/xpan/nas`)) return { status: 200, body: { errno: 0, uk: '999' } };
    if (url.startsWith(`${WEB}/api/create`)) return { status: 200, body: { errno: 0, fs_id: '1' } };
    if (url.startsWith(`${WEB}/share/transfer`)) return { status: 200, body: { errno: -9, errmsg: '失效' } };
    if (url.startsWith(`${WEB}/api/filemanager`)) {
      assert.equal(paramsOf(url).opera, 'delete');
      const form = new URLSearchParams(options.body);
      const list = JSON.parse(form.get('filelist'));
      assert.match(list[0], /^\/DsPlayer临时转存\/tr_[0-9a-f-]{36}$/);
      return { status: 200, body: { errno: 0 } };
    }
    return null;
  });
  try {
    const { driver, staged } = newDriver();
    await assert.rejects(
      driver.shareFileUrl({
        share: SHARE_SESSION,
        file: { id: '177', name: 'doc.pdf', isDirectory: false, size: 100, token: '/docs/doc.pdf' },
        auth: AUTH,
        forPlayback: false,
      }),
      /百度文件或分享已失效/,
    );
    const deleteCall = fake.urls('/api/filemanager')[0];
    assert.ok(deleteCall, '失败立即清理临时目录');
    assert.equal(staged.length, 1);
  } finally {
    fake.restore();
  }
});

test('分享下载：自己的分享不转存，直接 filemetas 取原链', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/rest/2.0/xpan/nas`)) {
      const q = paramsOf(url);
      if (q.method === 'uinfo') return { status: 200, body: { errno: 0, uk: '456789' }, headers: {} };
    }
    if (url.startsWith(`${WEB}/api/filemetas`)) {
      const q = paramsOf(url);
      assert.equal(q.dlink, '1');
      assert.equal(q.fsids, JSON.stringify(['177']));
      assert.match(options.headers['User-Agent'], /^netdisk;13\.15\.4;/);
      return { status: 200, body: { errno: 0, info: [{ fs_id: '177', dlink: 'https://d.pcs.baidu.com/file/own' }] } };
    }
    return null;
  });
  try {
    const { driver, staged } = newDriver();
    const spec = await driver.shareFileUrl({
      share: SHARE_SESSION,
      file: { id: '177', name: 'doc.pdf', isDirectory: false, size: 100, token: '/docs/doc.pdf' },
      auth: AUTH,
      forPlayback: false,
    });
    assert.equal(spec.url, 'https://d.pcs.baidu.com/file/own');
    assert.equal(spec.cleanupToken, null, '自己的分享不建临时目录');
    assert.equal(staged.length, 0);
    assert.equal(fake.urls('/api/create').length, 0);
  } finally {
    fake.restore();
  }
});

// ───────── 个人盘 ─────────

test('personalList：App 路线被拒（-6）后回退 Web 路线重列', async () => {
  let appRejected = false;
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/api/list`)) {
      const q = paramsOf(url);
      if (q.channel === 'chunlei') {
        assert.equal(q.web, '1');
        assert.equal(q.clienttype, '0');
        assert.equal(q.page, '1');
        assert.equal(q.dir, '/');
        assert.equal(options.headers.Referer, `${WEB}/disk/main`);
        assert.match(options.headers['User-Agent'], /Chrome\/124/);
        return { status: 200, body: { errno: 0, list: [{ fs_id: '177', path: '/a.mp4', server_filename: 'a.mp4', size: 10, isdir: 0, server_mtime: '1' }] } };
      }
      if (!appRejected) {
        appRejected = true;
        return { status: 200, body: { errno: -6 } };
      }
      return null;
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ parent: '0', auth: AUTH });
    assert.equal(out.files[0].token, '/a.mp4');
    assert.equal(appRejected, true);
  } finally {
    fake.restore();
  }
});

test('personalFileUrl：非视频走 filemetas（数字 fs_id 兜底路线）', async () => {
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/api/filemetas`)) {
      const q = paramsOf(url);
      assert.equal(q.dlink, '1');
      assert.equal(q.fsids, JSON.stringify(['177']));
      assert.equal(q.app_id, '250528');
      assert.equal(q.bdstoken, crypto.md5('abc123'));
      assert.match(options.headers['User-Agent'], /^netdisk;13\.15\.4;/);
      return { status: 200, body: { errno: 0, info: [{ fs_id: '177', dlink: 'https://d.pcs.baidu.com/file/personal' }] } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const spec = await driver.personalFileUrl({
      file: { id: '177', name: 'doc.pdf', isDirectory: false, size: 100, token: '' },
      auth: AUTH,
      forPlayback: false,
    });
    assert.equal(spec.url, 'https://d.pcs.baidu.com/file/personal');
    assert.equal(spec.cleanupToken, null);
  } finally {
    fake.restore();
  }
});

test('runCleanup：校验目录形态后走 filemanager delete', async () => {
  const directory = `/DsPlayer临时转存/tr_${'0'.repeat(8)}-${'1'.repeat(4)}-${'2'.repeat(4)}-${'3'.repeat(4)}-${'4'.repeat(12)}`;
  const fake = installFake((method, url, options) => {
    if (url.startsWith(`${WEB}/api/filemanager`)) {
      const q = paramsOf(url);
      assert.equal(q.opera, 'delete');
      assert.equal(q.newVerify, '1');
      assert.equal(q.onnest, 'fail');
      assert.deepEqual(JSON.parse(new URLSearchParams(options.body).get('filelist')), [directory]);
      return { status: 200, body: { errno: 0 } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    await driver.runCleanup({ directory, credential: AUTH });
    await assert.rejects(driver.runCleanup({ directory: '/别删我', credential: AUTH }), /临时目录标识无效/);
    assert.equal(fake.calls.length, 1, '非法调用不发出请求');
  } finally {
    fake.restore();
  }
});

// ───────── 登录 ─────────

test('webLogin：pan.baidu.com 读 Cookie，BDUSS 到手即完成', () => {
  const { driver } = newDriver();
  const target = driver.webLogin();
  assert.equal(target.url, 'https://pan.baidu.com/');
  assert.equal(target.capture, 'cookie');
  assert.deepEqual(target.readyWhen, { type: 'cookie_has', names: ['BDUSS'] });
  assert.equal(target.userAgent, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36');
  // wenxi 打开登录页前清该平台 cookie（残留 passport 半登录态会干扰官方页）
  assert.deepEqual(target.clearCookieDomains, ['https://pan.baidu.com', 'https://passport.baidu.com']);
});

test('网页登录：BDUSS Cookie → 校验账号 → done', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/api/list`)) return { status: 200, body: { errno: 0, list: [] } };
    if (url.startsWith(`${WEB}/api/quota`)) return { status: 200, body: { errno: 0, used: '1', total: '2' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, `${WEB}/`);
    const again = await driver.loginPoll({ input: { webResult: { cookies: 'STOKEN=x' } }, data });
    assert.equal(again.kind, 'web', '未拿到 BDUSS 继续等待');
    const done = await driver.loginPoll({ input: { webResult: { cookies: 'BDUSS=zz; STOKEN=q' } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, 'BDUSS=zz; STOKEN=q');
    assert.match(done.credentials.installationDevice, /^[A-F0-9]{32}\|0$/);
    assert.equal(done.account.name, '百度用户');
  } finally {
    fake.restore();
  }
});

test('短信登录：装桥 → 发送 → 验证码 → 完成', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/api/list`)) return { status: 200, body: { errno: 0, list: [] } };
    if (url.startsWith(`${WEB}/api/quota`)) return { status: 200, body: { errno: 0, used: '1', total: '2' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const snapshot = JSON.stringify({ ready: true, mode: 'sms', phase: '' });

    const start = await driver.loginStart({ mode: 'sms', input: { mobile: '13812345678' }, data });
    assert.equal(start.kind, 'web');
    assert.match(start.web.script, /__asterlinkBaiduLogin/);
    assert.equal(start.web.capture, 'script');

    const send = await driver.loginPoll({ input: { webResult: { value: snapshot, cookies: '' } }, data });
    assert.equal(send.kind, 'web');
    assert.match(send.web.script, /"send"/);
    assert.match(send.web.script, /13812345678/);
    assert.match(send.web.script, /"agreed":true/);

    const watching = await driver.loginPoll({ input: { webResult: { value: 'started', cookies: '' } }, data });
    assert.equal(watching.kind, 'web');

    const sms = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ ready: true, mode: 'sms', phase: 'sent' }), cookies: '' } },
      data,
    });
    assert.equal(sms.kind, 'sms');
    assert.equal(sms.mobile, '138****5678');
    assert.equal(sms.expiresAt, FIXED + 600000);

    await assert.rejects(driver.loginPoll({ input: { code: '12' }, data }), /6位短信验证码/);

    const submit = await driver.loginPoll({ input: { code: '123456' }, data });
    assert.equal(submit.kind, 'web');
    assert.match(submit.web.script, /"submit"/);
    assert.match(submit.web.script, /123456/);

    const watching2 = await driver.loginPoll({ input: { webResult: { value: 'started', cookies: '' } }, data });
    assert.equal(watching2.kind, 'web');

    const done = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ ready: true, mode: 'sms', phase: 'completing' }), cookies: 'BDUSS=zz; STOKEN=q' }, device: { model: 'M2012K11AC', os: '12' } },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, 'BDUSS=zz; STOKEN=q');
    await assert.rejects(driver.loginStart({ mode: 'sms', input: { mobile: '123' }, data: {} }), /正确的手机号/);
  } finally {
    fake.restore();
  }
});

test('短信登录：桥命令被拒时明示未就绪', async () => {
  const { driver } = newDriver();
  const data = {};
  await driver.loginStart({ mode: 'sms', input: { mobile: '13812345678' }, data });
  // 未就绪时观察脚本继续等待，不误报
  const waiting = await driver.loginPoll({ input: { webResult: { value: '{}', cookies: '' } }, data });
  assert.equal(waiting.kind, 'web');
  // 下发发送命令后桥回非 started/ready → 按 wenxi 文案明示
  await driver.loginPoll({ input: { webResult: { value: JSON.stringify({ ready: true, mode: 'sms', phase: '' }), cookies: '' } }, data });
  await assert.rejects(
    driver.loginPoll({ input: { webResult: { value: 'invalid', cookies: '' } }, data }),
    /百度登录尚未就绪或正在验证/,
  );
});

test('扫码登录：桥模式切换 → 失效刷新 → Cookie 完成', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/api/list`)) return { status: 200, body: { errno: 0, list: [] } };
    if (url.startsWith(`${WEB}/api/quota`)) return { status: 200, body: { errno: 0, used: '1', total: '2' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const data = {};
    const start = await driver.loginStart({ mode: 'qrcode', input: {}, data });
    assert.equal(start.kind, 'web');

    const modeSwitch = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ ready: true, mode: 'sms', phase: '' }), cookies: '' } },
      data,
    });
    assert.match(modeSwitch.web.script, /"mode"/);
    assert.match(modeSwitch.web.script, /"qrcode"/);

    const modeReady = await driver.loginPoll({ input: { webResult: { value: 'ready', cookies: '' } }, data });
    assert.equal(modeReady.kind, 'web');

    const refresh = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ ready: true, mode: 'qrcode', qrState: 'expired' }), cookies: '' } },
      data,
    });
    assert.match(refresh.web.script, /"refresh"/);

    const refreshReady = await driver.loginPoll({ input: { webResult: { value: 'ready', cookies: '' } }, data });
    assert.equal(refreshReady.kind, 'web');

    const waiting = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ ready: true, mode: 'qrcode', qrState: 'waiting' }), cookies: '' } },
      data,
    });
    assert.equal(waiting.kind, 'web');
    assert.equal(waiting.message, '请使用百度网盘 App 扫码并确认登录');

    const scanned = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ ready: true, mode: 'qrcode', qrState: 'scanned' }), cookies: '' } },
      data,
    });
    assert.equal(scanned.message, '已扫码，请在手机百度网盘中确认');

    const done = await driver.loginPoll({ input: { webResult: { cookies: 'BDUSS=zz' } }, data });
    assert.equal(done.kind, 'done');
  } finally {
    fake.restore();
  }
});

test('直填 Cookie 登录：normalize 后校验账号', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${WEB}/api/list`)) return { status: 200, body: { errno: 0, list: [] } };
    if (url.startsWith(`${WEB}/api/quota`)) return { status: 200, body: { errno: 0, used: '1', total: '2' } };
    return null;
  });
  try {
    const { driver } = newDriver();
    const done = await driver.loginStart({ mode: 'cookie', input: { raw: ' Cookie: BDUSS=zz ' }, data: {} });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, 'BDUSS=zz');
    await assert.rejects(driver.loginStart({ mode: 'password', input: {}, data: {} }), /不支持该登录方式/);
  } finally {
    fake.restore();
  }
});
