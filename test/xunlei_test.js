'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { XunleiDriver } = require('../lib/drivers/xunlei');
const xl = require('../lib/drivers/xunlei_login');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const makeJwt = (payload) => `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}.sig`;
const EXP = Math.floor(FIXED / 1000) + 3600;
const ACCESS = makeJwt({ exp: EXP, sub: 'u1', name: '雷友' });
const APP_DEVICE = 'a'.repeat(32);

/** 云盘 API 成功响应（wenxi pan() 判据：successful && error 空 && error_code 0）。 */
const xok = (data) => ({ status: 200, body: { error: '', error_code: 0, ...data } });

const newDriver = (overrides = {}) => {
  const staged = [];
  const executed = [];
  const driver = new XunleiDriver({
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

/** 登录三件套 + 账号接口的公共路由。 */
function loginRoutes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.includes('/xluser.core.login/v3/login')) {
      return { status: 200, body: { errorCode: '0', error: 'success', sessionID: 'SID', userID: 'u1', nickName: '雷友' } };
    }
    if (url.includes('/v1/shield/captcha/init')) return { status: 200, body: { captcha_token: 'CAP' } };
    if (url.includes('/v1/auth/signin/token')) return { status: 200, body: { access_token: ACCESS, refresh_token: 'R1', expires_in: 3600 } };
    if (url.endsWith('/drive/v1/about')) return xok({ quota: { usage: '123', limit: '1024' } });
    return null;
  };
}

const passwordInput = { username: '13800138000', password: 'pw123' };

test('密码登录全流程', async () => {
  const fake = installFake(loginRoutes());
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: passwordInput, data });
    assert.equal(step.kind, 'done');
    assert.deepEqual(step.account, { name: '雷友', used: 123, total: 1024 });
    // v3/login 请求体：devicesign 与公共字段（xunlei_login.dart:44-67, 108-119）
    const loginCall = fake.urls('/v3/login')[0];
    const body = JSON.parse(loginCall.options.body);
    assert.equal(body.userName, '13800138000');
    assert.equal(body.passWord, 'pw123');
    assert.equal(body.isMd5Pwd, '0');
    assert.equal(body.appid, '40');
    assert.equal(body.clientVersion, '25.0.5.25');
    assert.match(body.devicesign, /^div101\./);
    assert.equal(body.devicesign.length, 71); // div101. + 32 位 id + 32 位 md5
    assert.match(loginCall.options.headers['User-Agent'], /xl-acc-sdk\/version-5\.1\.3\.513006/);
    // captcha/init：meta 里的签名链（xunlei_login.dart:226-240）
    const captcha = JSON.parse(fake.urls('/shield/captcha/init')[0].options.body);
    assert.equal(captcha.client_id, xl.CLIENT_ID);
    assert.equal(captcha.meta.captcha_sign, xl.captchaSign(captcha.device_id, String(FIXED)));
    assert.equal(captcha.meta.username, '13800138000');
    // signin/token：携带验证码令牌（xunlei_login.dart:246-256）
    const tokenCall = fake.urls('/v1/auth/signin/token')[0];
    assert.deepEqual(JSON.parse(tokenCall.options.body), {
      client_id: xl.CLIENT_ID,
      client_secret: xl.CLIENT_SECRET,
      provider: 'access_end_point_token',
      signin_token: 'SID',
    });
    assert.equal(tokenCall.options.headers['X-Captcha-Token'], 'CAP');
    assert.equal(step.credentials.captchaToken, 'CAP');
  } finally {
    fake.restore();
  }
});

test('密码登录：安全验证转 web step，验证完成重放登录', async () => {
  let logins = 0;
  const fake = installFake(
    loginRoutes((method, url) => {
      if (url.includes('/v3/login')) {
        logins += 1;
        if (logins === 1) {
          return { status: 200, body: { error: 'review_panel', errorDesc: '请完成安全验证', reviewurl: 'https://security.xunlei.com/verify?creditkey=CK&token=T' } };
        }
        return undefined;
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: passwordInput, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.message, '请完成安全验证');
    const url = new URL(step.web.url);
    assert.equal(url.hostname, 'security.xunlei.com');
    const sign = url.searchParams.get('deviceid');
    assert.equal(sign.length, 71);
    assert.equal(sign, xl.deviceSign(data.device.deviceId)); // withDeviceSign 附加的设备签名

    const done = await driver.loginPoll({ input: { webResult: { url: step.web.url } }, data });
    assert.equal(done.kind, 'done');
    assert.equal(logins, 2);
  } finally {
    fake.restore();
  }
});

test('密码登录：账号密码错误透出服务端文案', async () => {
  const fake = installFake(
    loginRoutes((m, url) =>
      url.includes('/v3/login') ? { status: 200, body: { errorCode: '11000011', errorDesc: '账号或密码错误' } } : undefined,
    ),
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(driver.loginStart({ mode: 'password', input: passwordInput, data: {} }), /账号或密码错误/);
  } finally {
    fake.restore();
  }
});

test('密码登录：入参校验', async () => {
  const { driver } = newDriver();
  await assert.rejects(driver.loginStart({ mode: 'password', input: { username: '', password: '' }, data: {} }), /请输入账号和密码/);
  await assert.rejects(
    driver.loginStart({ mode: 'password', input: { username: 'a'.repeat(255), password: 'p' }, data: {} }),
    /账号或密码过长/,
  );
  await assert.rejects(driver.loginStart({ mode: 'face', input: {}, data: {} }), /不支持该登录方式/);
});

test('短信登录：发送 → 校验 → 完成', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('/v3/sendsms')) return { status: 200, body: { error: 'success', errorCode: '0', creditkey: 'CK', token: 'T' } };
      if (url.includes('/v3/smslogin')) return { status: 200, body: { errorCode: '0', error: 'success', sessionID: 'SID2', userID: 'u1', nickName: '雷友' } };
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    const sms = await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    assert.equal(sms.kind, 'sms');
    assert.equal(sms.mobile, '138****8000');
    const send = JSON.parse(fake.urls('/v3/sendsms')[0].options.body);
    assert.equal(send.mobile, '13800138000');
    assert.equal(send.register, '0');

    const done = await driver.loginPoll({ input: { code: '1234' }, data });
    assert.equal(done.kind, 'done');
    const verify = JSON.parse(fake.urls('/v3/smslogin')[0].options.body);
    assert.equal(verify.creditkey, 'CK');
    assert.equal(verify.smsCode, '1234');
    assert.equal(verify.token, 'T');
    // 短信登录不保存密码（wenxi sms 不加 username/password）
    assert.equal(done.credentials.password, undefined);
    assert.equal(done.credentials.authType, undefined);
  } finally {
    fake.restore();
  }
});

test('短信登录：验证码错误与失效分支', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('/v3/sendsms')) return { status: 200, body: { error: 'success', errorCode: '0', creditkey: 'CK', token: 'T' } };
      if (url.includes('/v3/smslogin')) return { status: 200, body: { errorCode: '10900001', errorDesc: '验证码错误' } };
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const data = {};
    await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    await assert.rejects(driver.loginPoll({ input: { code: '12' }, data }), /请输入正确的短信验证码/);
    await assert.rejects(driver.loginPoll({ input: { code: '0000' }, data }), /验证码错误/);
  } finally {
    fake.restore();
  }
});

test('网页登录：localStorage 采集 JSON → webToken 凭据', async () => {
  const fake = installFake(loginRoutes());
  try {
    const { driver } = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, xl.LOGIN_URL);
    assert.equal(step.web.capture, 'script');
    assert.match(step.web.script, /credentials_Xqp0kJBXWhwaTpB6/);
    assert.deepEqual(step.web.clearCookieDomains, ['https://i.xunlei.com', 'https://xluser-ssl.xunlei.com']);

    const deviceId = 'c'.repeat(32);
    const done = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ access_token: ACCESS, refresh_token: 'RW'.repeat(9), captcha_token: 'CW'.repeat(24), device_id: deviceId }) } },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.clientId, xl.WEB_CLIENT_ID);
    assert.equal(done.credentials.authType, 'webToken');
    assert.equal(done.credentials.deviceId, deviceId);
    assert.equal(done.credentials.captchaToken, 'CW'.repeat(24));

    // 未采集到凭据 → 重新返回 web step 让壳重采
    const fresh = {};
    await driver.loginStart({ mode: 'web', input: {}, data: fresh });
    const again = await driver.loginPoll({ input: { webResult: {} }, data: fresh });
    assert.equal(again.kind, 'web');
    assert.match(again.message, /尚未检测到/);
  } finally {
    fake.restore();
  }
});

test('probe：令牌未过期直接查账号；过期先刷新（app 型 form）', async () => {
  const fake = installFake(
    loginRoutes((m, url, options) => {
      if (url.includes('/v1/auth/token')) {
        assert.equal(options.contentType, 'application/x-www-form-urlencoded; charset=utf-8');
        const body = new URLSearchParams(options.body);
        assert.equal(body.get('grant_type'), 'refresh_token');
        assert.equal(body.get('client_id'), xl.CLIENT_ID);
        assert.equal(body.get('client_secret'), xl.CLIENT_SECRET);
        assert.equal(body.get('refresh_token'), 'R0');
        assert.equal(options.headers['X-Device-Id'], APP_DEVICE);
        return { status: 200, body: { access_token: ACCESS, refresh_token: 'R1' } };
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const auth = {
      primary: makeJwt({ exp: Math.floor(FIXED / 1000) - 10, sub: 'u1' }),
      accessToken: makeJwt({ exp: Math.floor(FIXED / 1000) - 10, sub: 'u1' }),
      refreshToken: 'R0',
      clientId: xl.CLIENT_ID,
      clientSecret: xl.CLIENT_SECRET,
      authType: 'passwordToken',
      username: 'u',
      password: 'p',
      deviceId: APP_DEVICE,
      peerId: 'b'.repeat(32),
    };
    const out = await driver.probe({ auth });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '雷友', used: 123, total: 1024 });
    assert.equal(out.authPatch.accessToken, ACCESS);
    assert.equal(out.authPatch.refreshToken, 'R1');
    // 设备标识已在凭据里，不再回填
    assert.equal(out.authPatch.deviceId, undefined);
    const about = fake.urls('/drive/v1/about')[0];
    assert.equal(about.options.headers.Authorization, `Bearer ${ACCESS}`);
    assert.equal(about.options.headers['X-Client-Id'], xl.CLIENT_ID);
  } finally {
    fake.restore();
  }
});

test('web 型凭据刷新走 JSON + 站点来源头', async () => {
  const fake = installFake(
    loginRoutes((m, url, options) => {
      if (url.includes('/v1/auth/token')) {
        assert.equal(options.contentType, 'application/json; charset=utf-8');
        const body = JSON.parse(options.body);
        assert.equal(body.client_id, xl.WEB_CLIENT_ID);
        assert.equal(body.client_secret, undefined);
        assert.equal(options.headers.Origin, 'https://pan.xunlei.com');
        assert.match(options.headers['User-Agent'], /Chrome\/131/);
        return { status: 200, body: { access_token: ACCESS } };
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const out = await driver.probe({
      auth: {
        primary: makeJwt({ exp: 1, sub: 'u9' }),
        accessToken: makeJwt({ exp: 1, sub: 'u9' }),
        refreshToken: 'RW',
        clientId: xl.WEB_CLIENT_ID,
        authType: 'webToken',
        userId: 'u9',
      },
    });
    assert.equal(out.ok, true);
    // web 凭据的 UA 是桌面浏览器 UA，经 UA 池绑定后回写 browserUserAgent
    assert.ok(out.authPatch.browserUserAgent);
  } finally {
    fake.restore();
  }
});

test('自动重登：刷新失败后用保存的密码重登并校验 userId', async () => {
  let tokens = 0;
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('/v1/auth/token')) {
        tokens += 1;
        return { status: 400, body: { error: 'invalid_grant' } };
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const out = await driver.probe({
      auth: {
        primary: makeJwt({ exp: Math.floor(FIXED / 1000) - 10, sub: 'u1' }),
        accessToken: makeJwt({ exp: Math.floor(FIXED / 1000) - 10, sub: 'u1' }),
        refreshToken: 'R0',
        clientId: xl.CLIENT_ID,
        clientSecret: xl.CLIENT_SECRET,
        authType: 'passwordToken',
        username: '13800138000',
        password: 'pw123',
        userId: 'u1',
        deviceId: APP_DEVICE,
        peerId: 'b'.repeat(32),
      },
    });
    assert.equal(out.ok, true);
    assert.equal(tokens, 1);
    assert.ok(out.authPatch.accessToken);
    assert.equal(out.authPatch.username, undefined); // 未变
    assert.equal(out.authPatch.autoLoginBlocked, undefined); // 本来就没被阻断，无需回填
  } finally {
    fake.restore();
  }
});

test('自动重登：重登被拒 → autoLoginBlocked + 明示失败', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('/v1/auth/token')) return { status: 400, body: { error: 'invalid_grant' } };
      if (url.includes('/v3/login')) return { status: 200, body: { errorCode: '10900002', errorDesc: '需要验证' } };
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const auth = {
      primary: makeJwt({ exp: Math.floor(FIXED / 1000) - 10, sub: 'u1' }),
      accessToken: makeJwt({ exp: Math.floor(FIXED / 1000) - 10, sub: 'u1' }),
      refreshToken: 'R0',
      clientId: xl.CLIENT_ID,
      clientSecret: xl.CLIENT_SECRET,
      authType: 'passwordToken',
      username: 'u',
      password: 'p',
      userId: 'u1',
    };
    await assert.rejects(driver.probe({ auth }), LoginRequired);
    const retry = await driver.probe({ auth: { ...auth, autoLoginBlocked: '1' } }).catch((e) => e);
    assert.ok(retry instanceof LoginRequired);
    assert.match(retry.message, /自动登录失败/);
    assert.equal(fake.urls('/drive/v1/about').length, 0); // 阻断后不再发业务请求
  } finally {
    fake.restore();
  }
});

test('分享解析：必须登录，列表分页与文件映射', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('/drive/v1/share/detail')) {
        return xok({ share_status: 'OK', next_page_token: '', files: [{ id: 's1', name: 'sub.mp4', kind: 'drive#file', size: 1 }] });
      }
      if (url.includes('/drive/v1/share?')) {
        return xok({
          title: '我的分享',
          share_status: 'OK',
          pass_code_token: 'PCT',
          next_page_token: '',
          files: [
            { id: 'f1', name: 'a.mp4', kind: 'drive#file', size: 100, hash: { md5: 'd41d8cd98f00b204e9800998ecf8427e' }, modified_time: '2024-01-01', thumbnail_link: 'http://t/1' },
            { id: 'd1', name: 'dir', kind: 'drive#folder', size: 0, parent_id: 'owner-only' },
          ],
        });
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const auth = tokenAuth();
    const out = await driver.shareResolve({ url: 'https://pan.xunlei.com/s/AbC_d-123', password: '88', auth });
    assert.equal(out.share.title, '我的分享');
    assert.equal(out.share.metadata.shareId, 'AbC_d-123');
    assert.equal(out.share.metadata.passCodeToken, 'PCT');
    assert.equal(out.files[0].hashType, 'md5');
    assert.equal(out.files[1].parentId, ''); // 分享根不透出 owner parent_id
    const shareCall = fake.urls('/drive/v1/share?')[0];
    assert.match(shareCall.url, /share_id=AbC_d-123&pass_code=88&limit=100/);
    assert.equal(shareCall.options.headers['X-Captcha-Token'], undefined);

    // 子目录走 share/detail
    await driver.shareList({ share: out.share, parent: 'd1', auth });
    const detail = fake.urls('/drive/v1/share/detail')[0];
    assert.match(detail.url, /parent_id=d1&pass_code_token=PCT/);
    // 非本家链接
    assert.equal(driver.shareId('https://pan.baidu.com/s/1abc'), null);
    assert.equal(driver.shareId('https://pan.xunlei.com/s/x_y-1'), 'x_y-1');
    // 游客不可解析
    await assert.rejects(driver.shareResolve({ url: 'https://pan.xunlei.com/s/x', password: '', auth: null }), /需要先登录/);
  } finally {
    fake.restore();
  }
});

test('分享解析：提取码错误明示', async () => {
  const fake = installFake(
    loginRoutes((m, url) => (url.includes('/drive/v1/share?') ? xok({ share_status: 'PASS_CODE_ERROR', files: [] }) : undefined)),
  );
  try {
    const { driver } = newDriver();
    await assert.rejects(
      driver.shareResolve({ url: 'https://pan.xunlei.com/s/x', password: 'bad', auth: tokenAuth() }),
      /迅雷分享提取码错误/,
    );
  } finally {
    fake.restore();
  }
});

const tokenAuth = () => ({
  primary: ACCESS,
  accessToken: ACCESS,
  refreshToken: 'R0',
  clientId: xl.CLIENT_ID,
  clientSecret: xl.CLIENT_SECRET,
  authType: 'passwordToken',
  username: 'u',
  password: 'p',
  userId: 'u1',
  deviceId: APP_DEVICE,
  peerId: 'b'.repeat(32),
});

test('分享播放：转存 → 登记 → 取链，UA 只带客户端标识', async () => {
  const fake = installFake(
    loginRoutes((m, url, options) => {
      if (url.endsWith('/drive/v1/files') && m === 'POST') {
        const body = JSON.parse(options.body);
        assert.equal(body.parent_id, '');
        assert.match(body.name, /^DsPlayer临时转存_/);
        return xok({ file: { id: 'dir1', name: body.name, kind: 'drive#folder', phase: 'PHASE_TYPE_COMPLETE' } });
      }
      if (url.includes('/drive/v1/share/restore')) {
        const body = JSON.parse(options.body);
        assert.equal(body.parent_id, 'dir1');
        assert.deepEqual(body.file_ids, ['f1']);
        assert.equal(body.specify_parent_id, true);
        return xok({ params: { trace_file_ids: JSON.stringify({ f1: 'n1' }) } });
      }
      if (url.includes('/drive/v1/files/n1')) {
        assert.match(url, /_magic=2021&usage=PLAY/);
        return xok({ name: 'a.mp4', size: 100, links: { 'application/octet-stream': { url: 'https://dl.xunlei.com/p/a.mp4' } } });
      }
      return undefined;
    }),
  );
  try {
    const { driver, staged, executed } = newDriver();
    const auth = tokenAuth();
    const share = {
      mode: 'share',
      rootId: '',
      metadata: { shareId: 'sid', passCode: '88', passCodeToken: 'PCT' },
    };
    const spec = await driver.shareFileUrl({ share, file: { id: 'f1', name: 'a.mp4', size: 100, isDirectory: false }, auth });
    assert.equal(spec.url, 'https://dl.xunlei.com/p/a.mp4');
    assert.deepEqual(spec.headers, { 'User-Agent': xl.APP_UA });
    assert.equal(spec.cleanupToken, 'tok1');
    assert.equal(staged.length, 1);
    assert.equal(executed.length, 0); // 成功时不清理，等壳播放完调 /pan/cleanup
    assert.deepEqual(staged[0].args.folderId, 'dir1');
  } finally {
    fake.restore();
  }
});

test('分享播放：转存失败立即清理临时目录', async () => {
  const fake = installFake(
    loginRoutes((m, url, options) => {
      if (url.endsWith('/drive/v1/files') && m === 'POST') {
        const body = JSON.parse(options.body);
        return xok({ file: { id: 'dir1', name: body.name, kind: 'drive#folder', phase: 'PHASE_TYPE_COMPLETE' } });
      }
      if (url.includes('/drive/v1/share/restore')) return xok({ error: 'restore_denied', error_code: 12001, error_description: '转存失败' });
      if (url.includes('/files:batchDelete')) {
        assert.deepEqual(JSON.parse(options.body), { ids: ['dir1'], space: '' });
        return xok({});
      }
      return undefined;
    }),
  );
  try {
    const { driver, executed } = newDriver();
    const share = { mode: 'share', rootId: '', metadata: { shareId: 'sid', passCode: '', passCodeToken: 'PCT' } };
    await assert.rejects(
      driver.shareFileUrl({ share, file: { id: 'f1', name: 'a.mp4', size: 1, isDirectory: false }, auth: tokenAuth() }),
      /转存失败/,
    );
    assert.equal(executed.length, 1);
  } finally {
    fake.restore();
  }
});

test('个人盘：列目录与取链', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('/drive/v1/files?') && m === 'GET' && !url.includes('/files/')) {
        assert.match(url, /parent_id=&page_token=&limit=100&with_audit=true/);
        assert.match(url, /filters=%7B%22trashed%22%3A%7B%22eq%22%3Afalse%7D%7D/);
        return xok({ next_page_token: '', files: [{ id: 'f1', name: 'v.mkv', kind: 'drive#file', size: 5, hashes: { sha1: 'x'.repeat(40) } }] });
      }
      if (url.includes('/drive/v1/files/f1')) return xok({ name: 'v.mkv', size: 5, links: { 'application/octet-stream': { url: 'https://dl.xunlei.com/p/v.mkv' } } });
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const out = await driver.personalList({ auth: tokenAuth() });
    assert.equal(out.files[0].name, 'v.mkv');
    assert.equal(out.files[0].hashType, 'sha1');
    const spec = await driver.personalFileUrl({ file: out.files[0], auth: tokenAuth() });
    assert.equal(spec.url, 'https://dl.xunlei.com/p/v.mkv');
    assert.equal(spec.cleanupToken, null);
  } finally {
    fake.restore();
  }
});

test('check：状态映射（匿名，不带账号凭据）', async () => {
  // xok 返回的就是 {status, body} 形态，路由直接回它
  let body = xok({ share_status: 'OK', files: [{ id: 'f1' }] });
  const fake = installFake((m, url) => (url.includes('/drive/v1/share?') ? body : null));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://pan.xunlei.com/s/abc' } }), 'ok');
    assert.equal(await driver.check({ item: { url: 'https://pan.xunlei.com/s/abc', password: '1234' } }), 'ok');
    body = xok({ share_status: 'PASS_CODE_NEED', files: [] });
    assert.equal(await driver.check({ item: { url: 'https://pan.xunlei.com/s/abc' } }), 'locked');
    body = xok({ share_status: 'EXPIRED', files: [] });
    assert.equal(await driver.check({ item: { url: 'https://pan.xunlei.com/s/abc' } }), 'bad');
    assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/1a' } }), 'unsupported');
    const call = fake.urls('/drive/v1/share?')[0];
    assert.equal(call.options.headers.Cookie, undefined);
    assert.match(call.url, /limit=1/);
  } finally {
    fake.restore();
  }
});

test('check：error_code 1004 判需提取码', async () => {
  const fake = installFake(() => ({
    status: 200,
    body: { error: 'pass_code_error', error_code: 1004, error_description: 'need pass code' },
  }));
  try {
    const { driver } = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://pan.xunlei.com/s/abc' } }), 'locked');
  } finally {
    fake.restore();
  }
});

test('captcha_invalid：刷新验证码令牌后重试一次', async () => {
  let abouts = 0;
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.endsWith('/drive/v1/about')) {
        abouts += 1;
        if (abouts === 1) return { status: 200, body: { error: 'captcha_invalid', error_code: 0, error_description: '验证码失效' } };
        return xok({ quota: { usage: '1', limit: '2' } });
      }
      return undefined;
    }),
  );
  try {
    const { driver } = newDriver();
    const out = await driver.probe({ auth: tokenAuth() });
    assert.equal(out.ok, true);
    const init = JSON.parse(fake.urls('/shield/captcha/init')[0].options.body);
    assert.equal(init.action, 'GET:/drive/v1/about');
    assert.equal(init.captcha_token, '');
    assert.equal(abouts, 2);
  } finally {
    fake.restore();
  }
});

test('凭据工具与登录失效', async () => {
  const { driver } = newDriver();
  const fields = driver.normalize(JSON.stringify({ access_token: ACCESS, refresh_token: 'R'.repeat(24) }));
  assert.equal(fields.accessToken, ACCESS);
  assert.equal(driver.plausible('not a token'), false);
  assert.throws(() => driver.normalize('short'), /请在迅雷网页完成登录/);

  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.endsWith('/drive/v1/about')) return { status: 401, body: { error: 'unauthenticated' } };
      if (url.includes('/v1/auth/token')) return { status: 400, body: { error: 'invalid_grant' } };
      return undefined;
    }),
  );
  try {
    const { driver: d2 } = newDriver();
    // 刷新与自动重登都被拒后，pan() 最终判「登录已失效」
    await assert.rejects(d2.probe({ auth: tokenAuth() }), LoginRequired);
  } finally {
    fake.restore();
  }
});
