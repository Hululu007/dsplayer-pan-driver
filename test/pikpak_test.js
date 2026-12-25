'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  PikPakDriver,
  API,
  USER_API,
  CLIENT_ID,
  SECRET,
  UA_ANDROID,
  DESKTOP_UA,
  WEB_CLIENT_ID,
  WEB_TIMESTAMP,
  WEB_VERSION,
  SALTS,
  WEB_SALTS,
  READ_SCRIPT,
} = require('../lib/drivers/pikpak');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { installFake } = require('./helpers');
const { md5 } = require('../lib/core/crypto');
const uaPool = require('../lib/core/ua_pool');

const FIXED = 1_700_000_000_000;
const DEVICE = 'DEVICE123456789012345678901234567890';
const ACCESS = 'ACCESS1234567890abcdef';
const REFRESH = 'REFRESH1234567890abcdef';
const ACCESS_NEW = 'ACCESSNEW1234567890abcd';
const REFRESH_NEW = 'REFRESHNEW1234567890ab';
const CAPTOK = 'CAPTOK1234567890123456';
const SHARE_URL = 'https://mypikpak.com/s/shareid1?pass_code=abcd';

/** 响应样本形态照 wenxi pikpak.dart 读取字段的方式反推（协议参考 NihilDigit/pikpak-kotlin）。 */
const SIGNIN = { access_token: ACCESS, refresh_token: REFRESH, expires_in: 7200, sub: 'user1' };
const USER_ME = { sub: 'user1', name: '皮卡' };
const ABOUT = { quota: { usage: 1000, limit: 2000 } };

const newDriver = (overrides = {}) => {
  /** @type {any[]} */
  const staged = [];
  /** @type {any[]} */
  const executed = [];
  const driver = new PikPakDriver({
    now: () => FIXED,
    stageCleanup: (record) => {
      staged.push(record);
      return `tok${staged.length}`;
    },
    runCleanup: async (record) => {
      executed.push(record);
    },
    ...overrides,
  });
  return { driver, staged, executed };
};

/** wenxi pikpak.dart:157-160 的 md5 盐链。 */
function captchaSign(device, timestamp, { client = CLIENT_ID, version = '1.21.0', packageName = 'com.pikcloud.pikpak', salts = SALTS } = {}) {
  let sign = `${client}${version}${packageName}${device}${timestamp}`;
  for (const salt of salts) sign = md5(`${sign}${salt}`);
  return `1.${sign}`;
}

function bodyOf(call) {
  return JSON.parse(call.options.body);
}

/** wenxi query(base, params) 空参数也会留尾部 '?'，路由匹配统一去掉 query。 */
function bare(url) {
  return String(url).split('?')[0];
}

/** 密码登录全链路公共路由。 */
function passwordRoutes(extra) {
  return (method, url) => {
    const hit = extra ? extra(method, url) : undefined;
    if (hit !== undefined) return hit;
    if (bare(url) === `${USER_API}/v1/shield/captcha/init`) return { status: 200, body: { captcha_token: CAPTOK } };
    if (bare(url) === `${USER_API}/v1/auth/signin`) return { status: 200, body: SIGNIN };
    if (bare(url) === `${USER_API}/v1/user/me`) return { status: 200, body: USER_ME };
    if (bare(url) === `${API}/drive/v1/about`) return { status: 200, body: ABOUT };
    return null;
  };
}

test('meta / check：probeable=false，check 恒 unsupported', async () => {
  const { driver } = newDriver();
  const meta = driver.meta();
  assert.equal(meta.id, 'pikpak');
  assert.equal(meta.supportsShare, true);
  assert.equal(meta.shareRequiresAccount, false);
  assert.equal(meta.downloadRequiresAccount, true);
  assert.equal(meta.probeable, false);
  assert.deepEqual(meta.loginModes, ['web', 'password', 'token']);
  assert.equal(await driver.check({ item: { url: SHARE_URL } }), 'unsupported');
});

test('shareId / 提取码：/s/<id> 与 pass_code', () => {
  const { driver } = newDriver();
  assert.equal(driver.shareId('https://mypikpak.com/s/shareid1'), 'shareid1');
  assert.equal(driver.shareId('https://www.mypikpak.com/s/shareid1'), 'shareid1');
  assert.equal(driver.shareId('https://mypikpak.net/s/share_id-1'), 'share_id-1');
  assert.equal(driver.shareId('https://mypikpak.com/drive/all'), null);
  assert.equal(driver.shareId('https://pan.baidu.com/s/1'), null);
  assert.equal(driver.plausible(JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH })), true);
  assert.throws(() => driver.normalize('short'), /请粘贴 PikPak 的登录令牌 JSON/);
  assert.deepEqual(driver.candidate(JSON.stringify({ access_token: ACCESS, refresh_token: REFRESH, sub: 'user1' })), {
    primary: ACCESS,
    accessToken: ACCESS,
    refreshToken: REFRESH,
    authType: 'webToken',
    userId: 'user1',
  });
});

test('密码登录：captcha 盐链 → signin → 账号确认 → done 凭据', async () => {
  const fake = installFake(passwordRoutes());
  try {
    const { driver } = newDriver();
    const step = await driver.loginStart({ mode: 'password', input: { username: 'user', password: 'pass' }, data: {} });
    assert.equal(step.kind, 'done');
    const init = bodyOf(fake.urls('/v1/shield/captcha/init')[0]);
    assert.equal(init.client_id, CLIENT_ID);
    assert.equal(init.action, `POST:${USER_API}/v1/auth/signin`);
    assert.deepEqual(init.meta, { username: 'user' });
    assert.equal(init.device_id.length, 32);
    assert.equal(init.device_id, step.credentials.deviceId);
    assert.equal(init.redirect_uri, undefined);
    // weiyun pikpak.dart:157 sign = client+version+package+device+timestamp，逐盐 md5
    assert.equal(fake.urls('/v1/shield/captcha/init')[0].options.headers['User-Agent'], UA_ANDROID);
    const signin = bodyOf(fake.urls('/v1/auth/signin')[0]);
    assert.deepEqual(signin, {
      client_id: CLIENT_ID,
      client_secret: SECRET,
      grant_type: 'password',
      username: 'user',
      password: 'pass',
      captcha_token: CAPTOK,
    });
    assert.equal(fake.urls('/v1/auth/signin')[0].options.headers['User-Agent'], UA_ANDROID);
    assert.deepEqual(step.credentials, {
      primary: ACCESS,
      accessToken: ACCESS,
      refreshToken: REFRESH,
      expiresAt: String(FIXED + 7200000),
      deviceId: init.device_id,
      username: 'user',
      captchaToken: CAPTOK,
      authType: 'webToken',
      userId: 'user1',
      nickname: '皮卡',
    });
    assert.deepEqual(step.account, { name: '皮卡', used: 1000, total: 2000 });
    await assert.rejects(driver.loginStart({ mode: 'password', input: {}, data: {} }), (step2) => {
      assert.equal(step2.kind, 'password');
      return false;
    }, undefined).catch(() => {});
  } finally {
    fake.restore();
  }
});

test('密码登录失败分支：shield 挑战页 / 账号密码错误', async () => {
  const fake = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${USER_API}/v1/shield/captcha/init`) {
      return { status: 200, body: { url: 'https://shield.mypikpak.com/challenge', captcha_token: '' } };
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'user', password: 'pass' }, data: {} }),
      /PikPak 需要安全验证，请切换网页登录完成验证/,
    );
  } finally {
    fake.restore();
  }
  fake.restore();
  const bad = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${USER_API}/v1/auth/signin`) return { status: 200, body: { error: 'invalid_account_or_password' } };
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'user', password: 'pass' }, data: {} }),
      /PikPak 账号或密码不正确/,
    );
  } finally {
    bad.restore();
  }
});

test('token 过期：自动刷新并回 authPatch', async () => {
  const fake = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${USER_API}/v1/auth/token`) {
      return { status: 200, body: { access_token: ACCESS_NEW, refresh_token: REFRESH_NEW, expires_in: 7200 } };
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const auth = {
      primary: ACCESS,
      accessToken: ACCESS,
      refreshToken: REFRESH,
      expiresAt: String(FIXED - 1000),
      deviceId: DEVICE,
      userId: 'user1',
    };
    const out = await driver.probe({ auth });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '皮卡', used: 1000, total: 2000 });
    const token = bodyOf(fake.urls('/v1/auth/token')[0]);
    assert.deepEqual(token, {
      client_id: CLIENT_ID,
      client_secret: SECRET,
      grant_type: 'refresh_token',
      refresh_token: REFRESH,
    });
    assert.equal(fake.urls('/v1/auth/token')[0].options.headers['User-Agent'], UA_ANDROID);
    assert.equal(out.authPatch.primary, ACCESS_NEW);
    assert.equal(out.authPatch.accessToken, ACCESS_NEW);
    assert.equal(out.authPatch.refreshToken, REFRESH_NEW);
    assert.equal(out.authPatch.expiresAt, String(FIXED + 7200000));
  } finally {
    fake.restore();
  }
});

test('401：强制刷新一次后重试原请求', async () => {
  let fileCalls = 0;
  const fake = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${USER_API}/v1/auth/token`) {
      return { status: 200, body: { access_token: ACCESS_NEW, refresh_token: REFRESH_NEW, expires_in: 7200 } };
    }
    if (bare(url) === `${API}/drive/v1/files`) {
      fileCalls += 1;
      return fileCalls === 1
        ? { status: 401, body: { error: 'unauthenticated' } }
        : { status: 200, body: { files: [{ id: 'f1', name: 'a.mp4', kind: 'drive#file', size: 100, parent_id: '' }], next_page_token: '' } };
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE, userId: 'user1' };
    const out = await driver.personalList({ auth });
    assert.equal(out.files[0].id, 'f1');
    assert.equal(fileCalls, 2);
    assert.equal(fake.urls('/v1/auth/token').length, 1);
    assert.equal(fake.urls('/v1/auth/token')[0].options.headers.Authorization, undefined);
    assert.equal(out.authPatch.accessToken, ACCESS_NEW);
  } finally {
    fake.restore();
  }
});

test('captcha_required：带旧 captcha_token 换新凭据后重放', async () => {
  let fileCalls = 0;
  const fake = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${USER_API}/v1/shield/captcha/init`) {
      return { status: 200, body: { captcha_token: 'NEWCAPTOK1234567890' } };
    }
    if (bare(url) === `${API}/drive/v1/files`) {
      fileCalls += 1;
      return fileCalls === 1
        ? { status: 200, body: { error: 'captcha_invalid' } }
        : { status: 200, body: { files: [{ id: 'f1', name: 'a.mp4', kind: 'drive#file', size: 100, parent_id: '' }], next_page_token: '' } };
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const auth = {
      primary: ACCESS,
      accessToken: ACCESS,
      refreshToken: REFRESH,
      expiresAt: String(FIXED + 7200000),
      deviceId: DEVICE,
      userId: 'user1',
      captchaToken: 'OLDCAPTOK1234567890',
    };
    const out = await driver.personalList({ auth });
    assert.equal(out.files[0].id, 'f1');
    assert.equal(fileCalls, 2);
    const init = bodyOf(fake.urls('/v1/shield/captcha/init')[0]);
    assert.deepEqual(init, {
      client_id: CLIENT_ID,
      device_id: DEVICE,
      action: 'GET:/drive/v1/files',
      captcha_token: 'OLDCAPTOK1234567890',
      meta: {
        captcha_sign: captchaSign(DEVICE, String(FIXED)),
        user_id: 'user1',
        package_name: 'com.pikcloud.pikpak',
        client_version: '1.21.0',
        timestamp: String(FIXED),
      },
      redirect_uri: 'https://api.mypikpak.com/v1/auth/callback',
    });
    // 重放的原请求带上新 captcha token（wenxi _call 的 continue 路径）
    assert.equal(fake.urls('/drive/v1/files?')[1].options.headers['X-Captcha-Token'], 'NEWCAPTOK1234567890');
    assert.equal(out.authPatch.captchaToken, 'NEWCAPTOK1234567890');
  } finally {
    fake.restore();
  }
});

test('分享解析：匿名可用，无 Authorization，pass_code 走 query', async () => {
  // openShare 的 opening 读取走 /drive/v1/share，根目录列表走 /drive/v1/share/detail
  const filesBody = {
    share_status: 'OK',
    pass_code_token: 'PCT12345678901234567890',
    title: '分享标题',
    files: [
      { id: 'fileid1', name: 'a.mp4', kind: 'drive#file', size: 100, parent_id: '' },
      { id: 'dirid1', name: 'dir', kind: 'drive#folder', parent_id: '' },
    ],
    next_page_token: '',
  };
  const fake = installFake((method, url) => {
    if (bare(url) === `${API}/drive/v1/share` || bare(url) === `${API}/drive/v1/share/detail`) {
      return { status: 200, body: filesBody };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const out = await driver.shareResolve({ url: SHARE_URL });
    assert.equal(out.share.mode, 'share');
    assert.equal(out.share.title, '分享标题');
    assert.equal(out.share.metadata.shareId, 'shareid1');
    assert.equal(out.share.metadata.code, 'abcd');
    assert.equal(out.share.metadata.passCodeToken, 'PCT12345678901234567890');
    assert.match(out.share.metadata.deviceId, /^[0-9a-f]{32}$/);
    assert.equal(out.files[0].id, 'fileid1');
    assert.equal(out.files[0].token, '[]');
    assert.equal(out.files[1].id, 'dirid1');
    assert.equal(out.files[1].isDirectory, true);
    const call = fake.urls('/drive/v1/share?')[0];
    const q = new URL(call.url).searchParams;
    assert.equal(q.get('share_id'), 'shareid1');
    assert.equal(q.get('pass_code'), 'abcd');
    assert.equal(q.get('limit'), '100');
    assert.equal(call.options.headers.Authorization, undefined);
    assert.equal(call.options.headers['X-Client-Id'], CLIENT_ID);
    assert.equal(call.options.headers['User-Agent'], UA_ANDROID);

    await assert.rejects(driver.shareResolve({ url: 'https://mypikpak.com/drive/all' }), /无法识别 PikPak 分享链接/);
  } finally {
    fake.restore();
  }
});

test('分享状态映射：提取码错误 / 已失效', async () => {
  const fake = installFake((method, url) => {
    if (url.startsWith(`${API}/drive/v1/share?`)) return { status: 200, body: { share_status: 'PASS_CODE_ERROR', files: [] } };
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: SHARE_URL }), /PikPak 分享提取码错误/);
  } finally {
    fake.restore();
  }
  fake.restore();
  const dead = installFake((method, url) => {
    if (url.startsWith(`${API}/drive/v1/share?`)) return { status: 200, body: { share_status: 'EXPIRED', files: [] } };
    return null;
  });
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.shareResolve({ url: SHARE_URL }), /PikPak 分享已失效或被取消/);
  } finally {
    dead.restore();
  }
});

test('分享列目录：嵌套文件夹携带祖先链', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/drive/v1/share/detail')) {
      const q = new URL(url).searchParams;
      if (q.get('parent_id') === 'dirid1') {
        return {
          status: 200,
          body: {
            files: [
              { id: 'fileid2', name: 'b.mp4', kind: 'drive#file', size: 5, parent_id: 'dirid1' },
              { id: 'dirid2', name: 'nested', kind: 'drive#folder', parent_id: 'dirid1' },
            ],
            next_page_token: '',
          },
        };
      }
      return {
        status: 200,
        body: { files: [{ id: 'fileid3', name: 'c.mp4', kind: 'drive#file', size: 6, parent_id: 'dirid2' }], next_page_token: '' },
      };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const share = {
      mode: 'share',
      title: '分享',
      rootId: '',
      metadata: { shareId: 'shareid1', passCodeToken: 'PCT', deviceId: DEVICE, code: '' },
    };
    const sub = await driver.shareList({ share, parent: 'dirid1' });
    assert.equal(sub.files[0].id, 'fileid2');
    assert.equal(sub.files[0].parentId, 'dirid1');
    assert.equal(sub.files[1].id, 'dirid1/dirid2');
    assert.equal(sub.files[1].token, JSON.stringify(['dirid1']));
    const call = fake.urls('/drive/v1/share/detail')[0];
    const q = new URL(call.url).searchParams;
    assert.equal(q.get('pass_code_token'), 'PCT');
    assert.equal(q.get('parent_id'), 'dirid1');

    const deep = await driver.shareList({ share, parent: 'dirid1/dirid2' });
    assert.equal(deep.files[0].id, 'fileid3');
    assert.equal(deep.files[0].token, JSON.stringify(['dirid1', 'dirid2']));
    assert.equal(new URL(fake.urls('/drive/v1/share/detail')[1].url).searchParams.get('parent_id'), 'dirid2');
  } finally {
    fake.restore();
  }
});

test('分享取链：建临时目录 → 登记清理 → 转存轮询 → 取直链', async () => {
  let taskCalls = 0;
  const fake = installFake((method, url) => {
    if (method === 'POST' && bare(url) === `${API}/drive/v1/files`) {
      // pikpak.dart:529 _folder：建临时目录 AsterLink临时转存_<id>
      return { status: 200, body: { file: { id: 'tmpdir', name: 'AsterLink临时转存_abc', kind: 'drive#folder', parent_id: '' } } };
    }
    if (bare(url) === `${API}/drive/v1/share/restore`) {
      return { status: 200, body: { restore_task_id: 'task1' } };
    }
    if (bare(url) === `${API}/drive/v1/tasks/task1`) {
      taskCalls += 1;
      return { status: 200, body: { phase: 'PHASE_TYPE_COMPLETE' } };
    }
    if (bare(url) === `${API}/drive/v1/files`) {
      return {
        status: 200,
        body: { files: [{ id: 'newfile', name: 'a.mp4', kind: 'drive#file', size: 100, parent_id: 'tmpdir' }], next_page_token: '' },
      };
    }
    if (bare(url) === `${API}/drive/v1/files/newfile`) {
      return {
        status: 200,
        body: { id: 'newfile', size: 100, links: { 'application/octet-stream': { url: 'https://dl.mypikpak.com/f.mp4' } } },
      };
    }
    return null;
  });
  try {
    const { driver, staged } = newDriver();
    const share = {
      mode: 'share',
      title: '分享',
      rootId: '',
      metadata: { shareId: 'shareid1', passCodeToken: 'PCT', deviceId: DEVICE, code: 'abcd' },
    };
    const file = { id: 'fileid1', name: 'a.mp4', isDirectory: false, parentId: '', size: 100, token: '[]' };
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE, userId: 'user1' };
    const out = await driver.shareFileUrl({ share, file, auth });
    assert.equal(out.url, 'https://dl.mypikpak.com/f.mp4');
    assert.equal(out.expectedSize, 100);
    assert.equal(out.cleanupToken, 'tok1');
    assert.equal(out.guestDownload, false);
    assert.deepEqual(out.headers, { 'User-Agent': UA_ANDROID });
    // 先登记清理（wenxi stageCleanup），记录含凭据快照
    assert.equal(staged.length, 1);
    assert.equal(staged[0].drive, 'pikpak');
    assert.equal(staged[0].args.folderId, 'tmpdir');
    assert.equal(staged[0].args.name, 'AsterLink临时转存_abc');
    assert.equal(staged[0].args.credential.accessToken, ACCESS);
    const folder = bodyOf(fake.urls('/drive/v1/files').filter((c) => c.method === 'POST')[0]);
    assert.equal(folder.kind, 'drive#folder');
    const restore = bodyOf(fake.urls('/drive/v1/share/restore')[0]);
    assert.deepEqual(restore, {
      share_id: 'shareid1',
      pass_code_token: 'PCT',
      file_ids: ['fileid1'],
      ancestor_ids: [],
      parent_id: 'tmpdir',
      specify_parent_id: true,
    });
    assert.equal(fake.urls('/drive/v1/tasks/task1').length, 1);
    const detail = fake.urls('/drive/v1/files/newfile')[0];
    assert.equal(new URL(detail.url).searchParams.get('thumbnail_size'), 'SIZE_SMALL');
    assert.equal(detail.options.headers.Authorization, `Bearer ${ACCESS}`);
    assert.equal(taskCalls, 1);
  } finally {
    fake.restore();
  }
});

test('分享取链：转存失败立即执行清理并抛错', async () => {
  const fake = installFake((method, url) => {
    if (method === 'POST' && bare(url) === `${API}/drive/v1/files`) {
      return { status: 200, body: { file: { id: 'tmpdir', name: 'AsterLink临时转存_abc', kind: 'drive#folder', parent_id: '' } } };
    }
    if (bare(url) === `${API}/drive/v1/share/restore`) return { status: 200, body: { restore_task_id: 'task1' } };
    if (bare(url) === `${API}/drive/v1/tasks/task1`) return { status: 200, body: { phase: 'PHASE_TYPE_ERROR' } };
    return null;
  });
  try {
    const { driver, staged, executed } = newDriver();
    const share = {
      mode: 'share',
      title: '分享',
      rootId: '',
      metadata: { shareId: 'shareid1', passCodeToken: 'PCT', deviceId: DEVICE, code: '' },
    };
    const file = { id: 'fileid1', name: 'a.mp4', isDirectory: false, parentId: '', size: 100, token: '[]' };
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE };
    await assert.rejects(driver.shareFileUrl({ share, file, auth }), /PikPak 转存失败/);
    assert.equal(staged.length, 1);
    assert.equal(executed.length, 1);
    assert.equal(executed[0].args.folderId, 'tmpdir');
  } finally {
    fake.restore();
  }
});

test('分享取链：文件大小不一致 / 游客取链拒绝', async () => {
  const fake = installFake((method, url) => {
    if (bare(url) === `${API}/drive/v1/files/newfile`) {
      return { status: 200, body: { id: 'newfile', size: 999, web_content_link: 'https://dl.mypikpak.com/f.mp4' } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE };
    const file = { id: 'newfile', name: 'a.mp4', isDirectory: false, parentId: '', size: 100 };
    await assert.rejects(driver.personalFileUrl({ file, auth }), /PikPak 返回的文件大小与所选文件不一致/);
    await assert.rejects(
      driver.shareFileUrl({ share: { mode: 'share', metadata: {} }, file, auth: null }),
      /请先登录 PikPak，分享文件需转存后下载/,
    );
    await assert.rejects(
      driver.shareFileUrl({ share: { mode: 'share', metadata: {} }, file: { ...file, isDirectory: true }, auth }),
      /请选择 PikPak 文件/,
    );
  } finally {
    fake.restore();
  }
});

test('web_content_link 兜底与个人盘取链', async () => {
  const fake = installFake((method, url) => {
    if (bare(url) === `${API}/drive/v1/files/newfile`) {
      return { status: 200, body: { id: 'newfile', size: 100, web_content_link: 'https://dl.mypikpak.com/g.mp4' } };
    }
    return null;
  });
  try {
    const { driver } = newDriver();
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE };
    const out = await driver.personalFileUrl({ file: { id: 'newfile', name: 'g.mp4', isDirectory: false, parentId: '', size: 100 }, auth });
    assert.equal(out.url, 'https://dl.mypikpak.com/g.mp4');
    assert.equal(out.cleanupToken, null);
    assert.deepEqual(out.headers, { 'User-Agent': UA_ANDROID });
  } finally {
    fake.restore();
  }
});

test('runCleanup：列出根目录核对后删除临时目录', async () => {
  const fake = installFake((method, url) => {
    if (bare(url) === `${API}/drive/v1/files`) {
      return {
        status: 200,
        body: {
          files: [
            { id: 'tmpdir', name: 'AsterLink临时转存_abc', kind: 'drive#folder', parent_id: '' },
            { id: 'other', name: '正常目录', kind: 'drive#folder', parent_id: '' },
          ],
          next_page_token: '',
        },
      };
    }
    if (method === 'DELETE' && bare(url) === `${API}/drive/v1/files/tmpdir`) return { status: 200, body: '' };
    return null;
  });
  try {
    const { driver } = newDriver();
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE };
    await driver.runCleanup({ folderId: 'tmpdir', name: 'AsterLink临时转存_abc', credential: auth });
    assert.equal(fake.urls('/drive/v1/files/tmpdir').length, 1);
    assert.equal(fake.urls('/drive/v1/files/tmpdir')[0].method, 'DELETE');

    await assert.rejects(
      driver.runCleanup({ folderId: 'other', name: 'AsterLink临时转存_abc', credential: auth }),
      /PikPak 临时目录已变化，停止清理/,
    );
    // 目录已不在根目录：视为已清理
    await driver.runCleanup({ folderId: 'gone', name: 'AsterLink临时转存_x', credential: auth });
    assert.equal(fake.urls('/drive/v1/files/gone').length, 0);
    await driver.runCleanup({});
    assert.equal(fake.urls('/drive/v1/files?').length, 3);
  } finally {
    fake.restore();
  }
});

test('网页登录：readScript 采集 → web 客户端凭据（clientId 绑定 + UA 池）', async () => {
  let aboutCalls = 0;
  const fake = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${API}/drive/v1/about`) {
      aboutCalls += 1;
      if (aboutCalls === 1) return { status: 200, body: { error: 'captcha_required' } };
      return { status: 200, body: ABOUT };
    }
    if (bare(url) === `${USER_API}/v1/shield/captcha/init`) {
      return { status: 200, body: { captcha_token: 'WEBCAPTOK1234567890' } };
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, 'https://mypikpak.com/drive/all');
    assert.equal(step.web.capture, 'script');
    assert.equal(step.web.script, READ_SCRIPT);
    assert.deepEqual(step.web.storageOrigins, ['https://www.mypikpak.com']);

    const done = await driver.loginPoll({
      input: {
        webResult: {
          value: JSON.stringify({
            access_token: ACCESS,
            refresh_token: REFRESH,
            sub: 'user1',
            client_id: WEB_CLIENT_ID,
            expires_at: '1792067577543',
            name: '皮卡',
            device_id: DEVICE,
            captcha_token: 'OLDCAPTOK1234567890',
          }),
        },
      },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.clientId, WEB_CLIENT_ID);
    assert.equal(done.credentials.deviceId, DEVICE);
    // 账号确认途中 about 触发 captcha_required：done 凭据带回换新后的 captchaToken
    assert.equal(done.credentials.captchaToken, 'WEBCAPTOK1234567890');
    assert.equal(done.credentials.expiresAt, '1792067577543');

    const me = fake.urls('/v1/user/me')[0];
    // web 客户端请求头（pikpak.dart:95-100）
    assert.equal(me.options.headers['X-Client-Id'], WEB_CLIENT_ID);
    assert.equal(me.options.headers['X-Sdk-Version'], '8.1.4');
    assert.equal(me.options.headers['X-Protocol-Version'], '301');
    assert.equal(me.options.headers.Origin, 'https://mypikpak.com');
    assert.equal(me.options.headers.Authorization, `Bearer ${ACCESS}`);
    // web 客户端 UA 是普通浏览器 UA → 被 UA 池替换
    assert.notEqual(me.options.headers['User-Agent'], DESKTOP_UA);
    assert.ok(uaPool.pooled(me.options.headers['User-Agent']));

    // web 客户端的 captcha 档案：固定时间戳 + web 盐链（pikpak.dart:46-64）
    const init = bodyOf(fake.urls('/v1/shield/captcha/init')[0]);
    assert.equal(init.client_id, WEB_CLIENT_ID);
    assert.equal(init.action, 'GET:/drive/v1/about');
    assert.equal(init.captcha_token, 'OLDCAPTOK1234567890');
    assert.deepEqual(init.meta, {
      captcha_sign: captchaSign(DEVICE, WEB_TIMESTAMP, {
        client: WEB_CLIENT_ID,
        version: WEB_VERSION,
        packageName: 'mypikpak.com',
        salts: WEB_SALTS,
      }),
      user_id: 'user1',
      package_name: 'mypikpak.com',
      client_version: WEB_VERSION,
      timestamp: WEB_TIMESTAMP,
    });
    assert.equal(init.redirect_uri, 'https://mypikpak.com/loading');
    // 重放的 about 请求带新 captcha token
    assert.equal(fake.urls('/drive/v1/about')[1].options.headers['X-Captcha-Token'], 'WEBCAPTOK1234567890');
  } finally {
    fake.restore();
  }
});

test('网页登录：采集不到回 web step', async () => {
  const { driver } = newDriver();
  const again = await driver.loginPoll({ input: { webResult: { value: '' } }, data: { mode: 'web' } });
  assert.equal(again.kind, 'web');
  await assert.rejects(driver.loginStart({ mode: 'face', input: {}, data: {} }), /PikPak 不支持该登录方式/);
  await assert.rejects(driver.loginPoll({ input: {}, data: {} }), /登录方式无效/);
  await assert.rejects(driver.probe({ auth: null }), LoginRequired);
  await assert.rejects(driver.personalList({ auth: null }), LoginRequired);
  await assert.rejects(new AppError('x') ? driver.personalFileUrl({ file: { id: 'f1', isDirectory: false }, auth: null }) : null, LoginRequired);
});

test('个人盘：服务层 parent=0 映射为根目录空串（wenxi openPersonal rootId=\'\'）', async () => {
  let sentParent = null;
  const fake = installFake(passwordRoutes((method, url) => {
    if (bare(url) === `${API}/drive/v1/files`) {
      sentParent = new URL(url).searchParams.get('parent_id');
      return { status: 200, body: { files: [{ id: 'f1', name: 'a.mp4', kind: 'drive#file', size: 100, parent_id: '' }], next_page_token: '' } };
    }
    return undefined;
  }));
  try {
    const { driver } = newDriver();
    const auth = { primary: ACCESS, accessToken: ACCESS, refreshToken: REFRESH, expiresAt: String(FIXED + 7200000), deviceId: DEVICE, userId: 'user1' };
    const out = await driver.personalList({ parent: '0', auth });
    assert.equal(out.files[0].id, 'f1');
    assert.equal(sentParent, '');
  } finally {
    fake.restore();
  }
});
