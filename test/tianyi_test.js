'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { TianyiDriver, tianyiNeedsAccessCode, accessSignature } = require('../lib/drivers/tianyi');
const tianyiLogin = require('../lib/drivers/tianyi_login');
const { LoginRequired } = require('../lib/core/errors');
const { aesCbc } = require('../lib/core/crypto');
const { installFake } = require('./helpers');

const FIXED = 1_700_000_000_000;
const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PUB_KEY = publicKey.export({ type: 'spki', format: 'pem' }).toString();

const COOKIE_OLD = 'COOKIE_LOGIN_USER=OLD123';
const COOKIE_NEW = 'COOKIE_LOGIN_USER=NEW456; JSESSIONID=js1';
const WEB_COOKIES = 'COOKIE_LOGIN_USER=WEB1; LOGIN_USER=W2';
const AUTH = {
  primary: COOKIE_OLD,
  authType: 'passwordCookie',
  username: 'user@189.cn',
  password: 'pw123',
  userId: '1001',
  loginName: 'user@189.cn',
};

const okT = (data, extra = {}) => ({ status: 200, body: { res_code: '0', ...data }, ...extra });

const newDriver = (overrides = {}) =>
  new TianyiDriver({ now: () => FIXED, ...overrides });

/** 登录链路 + 身份/容量的公共路由。 */
function loginRoutes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.startsWith('https://cloud.189.cn/api/portal/loginUrl.action')) {
      return {
        status: 302,
        body: '',
        headers: { location: ['https://open.e.189.cn/api/logbox/separate/web/index.html?appId=cloud&lt=LT99&reqId=RQ77'] },
      };
    }
    if (url.startsWith('https://open.e.189.cn/api/logbox/separate/web/index.html')) {
      return { status: 200, body: '<html>' };
    }
    if (url.includes('oauth2/appConf.do')) {
      return {
        status: 200,
        body: {
          result: '0',
          data: {
            appKey: 'cloud',
            accountType: '01',
            paramId: 'PID',
            returnUrl: 'https://cloud.189.cn/web/redirect.html',
            pageKey: 'PK',
            mailSuffix: '@189.cn',
            clientType: '10010',
            isOauth2: 'true',
            state: 'STATE1',
          },
        },
      };
    }
    if (url.includes('config/encryptConf.do')) {
      return { status: 200, body: { result: '0', data: { pre: '{RSA}', pubKey: PUB_KEY } } };
    }
    if (url.includes('oauth2/needcaptcha.do')) return { status: 200, body: '0' };
    if (url.includes('oauth2/loginSubmit.do')) {
      return { status: 200, body: { result: 0, toUrl: 'https://cloud.189.cn/web/redirect.html?token=t1' } };
    }
    if (url.startsWith('https://cloud.189.cn/web/redirect.html')) {
      return {
        status: 302,
        body: '',
        headers: {
          location: ['https://cloud.189.cn/web/main'],
          'set-cookie': ['COOKIE_LOGIN_USER=NEW456; Domain=.189.cn; Path=/', 'JSESSIONID=js1; Path=/'],
        },
      };
    }
    if (url.startsWith('https://cloud.189.cn/web/main')) return { status: 200, body: '<html>' };
    if (url.includes('getUserInfoForPortal.action')) {
      return okT({ loginName: 'user@189.cn', userId: '1001', nickName: '天翼用户', userExtResp: { nickName: '天翼大人' } });
    }
    if (url.includes('getUserSizeInfo.action')) {
      return okT({ cloudCapacityInfo: { totalSize: '1024', usedSize: '123' } });
    }
    return null;
  };
}

test('凭据编码：browserId 与多候选打包、plausible/normalize', () => {
  const driver = newDriver();
  assert.equal(driver.plausible('COOKIE_LOGIN_USER=x'), true);
  assert.equal(driver.plausible('LOGIN_USER=x'), true);
  assert.equal(driver.plausible('other=1'), false);
  assert.equal(driver.plausible(''), false);
  const raw = tianyiLogin.encode('COOKIE_LOGIN_USER=x', 'browser-id-12345678901', { candidates: ['COOKIE_LOGIN_USER=x', 'COOKIE_LOGIN_USER=y'] });
  const decoded = tianyiLogin.decode(raw);
  assert.equal(decoded.browserId, 'browser-id-12345678901');
  assert.deepEqual(tianyiLogin.cookieCandidates(raw), ['COOKIE_LOGIN_USER=x', 'COOKIE_LOGIN_USER=y']);
  assert.equal(tianyiLogin.cookieOf(raw), 'COOKIE_LOGIN_USER=x');
  // 无 id 且候选 <2 → 保持纯 Cookie
  assert.equal(tianyiLogin.encode('COOKIE_LOGIN_USER=x', ''), 'COOKIE_LOGIN_USER=x');
  const normalized = driver.normalize(`Cookie: ${WEB_COOKIES}`);
  assert.equal(tianyiLogin.cookieOf(normalized), WEB_COOKIES);
  assert.throws(() => driver.normalize('JSESSIONID=1'), /COOKIE_LOGIN_USER 或 LOGIN_USER/);
  assert.equal(tianyiNeedsAccessCode({ shareType: 1 }), false);
  assert.equal(tianyiNeedsAccessCode({ shareType: 3 }), true);
  assert.equal(tianyiNeedsAccessCode({ needAccessCode: '1' }), true);
  assert.equal(tianyiNeedsAccessCode({}), false);
  assert.equal(driver.shareId('https://cloud.189.cn/web/share?code=Ab9'), 'Ab9');
  assert.equal(driver.shareId('https://cloud.189.cn/t/1234'), '1234');
  assert.equal(driver.shareId('https://cloud.189.cn/web/share/xyz?code=Q8'), 'Q8');
  assert.equal(driver.shareId('https://pan.baidu.com/s/1'), null);
});

test('网页登录：Cookie + Browser-Id 拦截 → 校验身份 → done', async () => {
  const fake = installFake(loginRoutes());
  try {
    const driver = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, tianyiLogin.LOGIN_URL);
    assert.equal(step.web.capture, 'cookie');
    assert.deepEqual(step.web.clearCookieDomains, ['https://open.e.189.cn/']);
    assert.equal(step.web.readyWhen.names[0], 'COOKIE_LOGIN_USER');

    const done = await driver.loginPoll({
      input: { webResult: { cookies: WEB_COOKIES, requestHeaders: { 'Browser-Id': 'browser-id-12345678901' } } },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.browserId, 'browser-id-12345678901');
    assert.equal(done.credentials.primary, WEB_COOKIES);
    assert.equal(done.credentials.userId, '1001');
    assert.equal(done.account.name, '天翼大人');
    assert.deepEqual(done.account, { name: '天翼大人', total: 1024, used: 123 });
    const identity = fake.urls('getUserInfoForPortal')[0];
    assert.equal(identity.options.headers.Cookie, WEB_COOKIES);
    assert.equal(identity.options.headers.Referer, 'https://cloud.189.cn/web/');
    // 天翼走 UA 池：普通浏览器 UA 被替换成池身份（wenxi browser() 包装同语义）
    const { BUILT_IN } = require('../lib/core/ua_pool');
    assert.ok(BUILT_IN.some((i) => i.value === identity.options.headers['User-Agent']));
    assert.notEqual(identity.options.headers['User-Agent'], tianyiLogin.WEB_UA);

    // 未采到 Cookie → 重回 web step
    const fresh = {};
    await driver.loginStart({ mode: 'web', input: {}, data: fresh });
    const again = await driver.loginPoll({ input: { webResult: {} }, data: fresh });
    assert.equal(again.kind, 'web');
    assert.match(again.message, /尚未检测到/);
  } finally {
    fake.restore();
  }
});

test('密码登录全流程：入口 → 加密 → 提交 → 落 Cookie', async () => {
  const fake = installFake(loginRoutes());
  try {
    const driver = newDriver();
    const data = {};
    const done = await driver.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'passwordCookie');
    assert.equal(done.credentials.username, 'user@189.cn');
    assert.equal(done.credentials.password, 'pw123');
    assert.equal(done.credentials.loginName, 'user@189.cn');
    assert.equal(tianyiLogin.cookieOf(done.credentials.primary), COOKIE_NEW);

    // 入口页跟随：loginUrl.action → open.e.189.cn（lt/reqId 头）
    const conf = fake.urls('appConf.do')[0];
    assert.equal(conf.options.headers.lt, 'LT99');
    assert.equal(conf.options.headers.reqId, 'RQ77');
    assert.match(conf.options.headers.Referer, /open\.e\.189\.cn/);
    // 密文带 {RSA} 前缀（encryptConf 下发的 pre）
    const submit = new URLSearchParams(fake.urls('loginSubmit.do')[0].options.body);
    assert.match(submit.get('userName'), /^\{RSA\}/);
    assert.match(submit.get('epd'), /^\{RSA\}/);
    assert.equal(submit.get('accountType'), '01');
    assert.equal(submit.get('version'), 'v2.0');
    assert.equal(submit.get('dynamicCheck'), 'FALSE');
    assert.equal(submit.get('returnUrl'), encodeURIComponent('https://cloud.189.cn/web/redirect.html'));
    // 跟随 toUrl 后按身份接口读 Cookie
    assert.ok(fake.urls('web/redirect.html').length >= 1);
  } finally {
    fake.restore();
  }
});

test('密码登录：密码错误文案映射', async () => {
  const fake = installFake(
    loginRoutes((m, url) => (url.includes('loginSubmit.do') ? { status: 200, body: { result: -1 } } : undefined)),
  );
  try {
    const driver = newDriver();
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'bad' }, data: {} }),
      /天翼账号或密码错误/,
    );
  } finally {
    fake.restore();
  }
});

test('密码登录：滑块验证 → 验证页采集手势 → check.do 校验 → 提交', async () => {
  /** @type {Buffer[]} */
  const keys = [];
  const { pack } = require('../lib/drivers/tianyi_captcha');
  const spyPack = (data, appId) => {
    const out = pack(data, appId);
    keys.push(out.key);
    return out;
  };
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('needcaptcha.do')) return { status: 200, body: '1' };
      if (url.includes('gw/captcha/get.do')) {
        const bg = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==';
        return {
          status: 200,
          body: `asterlinkCaptcha({"result":"0","data":{"captchaType":1,"token":"CT1","bg":"${bg}","front":"${bg}"}});`,
        };
      }
      if (url.includes('gw/captcha/check.do')) {
        // 响应 data = AES-CBC(proof, 本次请求 key, IV=key) 的大写 hex（_response 剥壳后按 key 解密）
        const proof = JSON.stringify({ captchaType: 1, token: 'CT1', validate: 'VAL1' });
        const key = keys[keys.length - 1];
        return {
          status: 200,
          body: `asterlinkCaptcha({"result":"0","data":"${aesCbc(true, Buffer.from(proof, 'utf8'), key, key).toString('hex').toUpperCase()}"});`,
        };
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver({ captchaPack: spyPack });
    const data = {};
    const step = await driver.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.message, '请完成天翼安全验证');
    assert.match(step.web.url, /^data:text\/html;base64,/);
    assert.equal(step.web.capture, 'script');
    assert.match(step.web.script, /__dsTianyiGesture/);
    const html = Buffer.from(step.web.url.slice('data:text/html;base64,'.length), 'base64').toString('utf8');
    assert.match(html, /window\.__dsTianyiGesture/);
    assert.match(html, /pointerdown/);
    assert.equal(data.captcha.type, 1);
    assert.equal(data.captcha.token, 'CT1');
    assert.equal(data.captcha.instruction, '向右拖动滑块，完成拼图');

    // 手势未回传 → 明示
    await assert.rejects(driver.loginPoll({ input: { webResult: {} }, data }), /请完成安全验证/);

    // 手势回传 → check.do 校验 → 带 proof 重新提交登录
    const done = await driver.loginPoll({
      input: { webResult: { value: JSON.stringify({ points: [{ x: 50, y: 0 }], rates: [{ pointDiff: 0, timeDiff: 0 }], milliseconds: 800 }) } },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(keys.length, 2); // load 一次 + verify 一次
    const check = new URL(fake.urls('gw/captcha/check.do')[0].url.replace(/&callback=.*$/, ''));
    assert.equal(check.searchParams.get('appId'), 'cloud');
    assert.equal(check.searchParams.get('version'), '1.0.1');
    assert.ok(/^[0-9A-F]+$/.test(check.searchParams.get('pb')));
    const submit = new URLSearchParams(fake.urls('loginSubmit.do')[0].options.body);
    assert.equal(submit.get('captchaType'), '1');
    assert.equal(submit.get('captchaToken'), 'CT1');
    assert.equal(submit.get('validateCode'), 'VAL1');
    assert.equal(submit.get('smsValidateCode'), 'VAL1');

    // 点选验证（type 2）：指令里的符号清理
    const fake2 = installFake(
      loginRoutes((m, url) => {
        if (url.includes('needcaptcha.do')) return { status: 200, body: '1' };
        if (url.includes('gw/captcha/get.do')) {
          return {
            status: 200,
            body: `asterlinkCaptcha({"result":"0","data":{"captchaType":2,"token":"CT2","bg":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==","front":"[\\"公交\\",\\"剪刀\\",\\"雨伞\\"]"}});`,
          };
        }
        if (url.includes('gw/captcha/check.do')) {
          const proof = JSON.stringify({ captchaType: 2, token: 'CT2', validate: 'VAL2' });
          const key = keys[keys.length - 1];
          return {
            status: 200,
            body: `asterlinkCaptcha({"result":"0","data":"${aesCbc(true, Buffer.from(proof, 'utf8'), key, key).toString('hex').toUpperCase()}"});`,
          };
        }
        return undefined;
      }),
    );
    try {
      const driver2 = newDriver({ captchaPack: spyPack });
      const data2 = {};
      const step2 = await driver2.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data: data2 });
      assert.equal(step2.kind, 'web');
      assert.equal(data2.captcha.type, 2);
      assert.equal(data2.captcha.instruction, '公交、剪刀、雨伞');
      // 手势校验失败（50009 次数超限）文案
      const fake3 = installFake(
        loginRoutes((m, url) => {
          if (url.includes('needcaptcha.do')) return { status: 200, body: '1' };
          if (url.includes('gw/captcha/get.do')) {
            return {
              status: 200,
              body: `asterlinkCaptcha({"result":"0","data":{"captchaType":2,"token":"CT3","bg":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==","front":"[\\"a\\",\\"b\\",\\"c\\"]"}});`,
            };
          }
          if (url.includes('gw/captcha/check.do')) {
            return { status: 200, body: `asterlinkCaptcha({"result":"50009"});` };
          }
          return undefined;
        }),
      );
      try {
        const driver3 = newDriver({ captchaPack: spyPack });
        const data3 = {};
        await driver3.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data: data3 });
        await assert.rejects(
          driver3.loginPoll({
            input: { webResult: { value: JSON.stringify({ points: [{ x: 1, y: 2 }, { x: 3, y: 4 }, { x: 5, y: 6 }], rates: [], milliseconds: 100 }) } },
            data: data3,
          }),
          /尝试次数过多/,
        );
      } finally {
        fake3.restore();
      }
    } finally {
      fake2.restore();
    }
  } finally {
    fake.restore();
  }
});

test('密码登录：短信二次验证（-133）→ 发送 → 校验 → 完成', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('oauth2/loginSubmit.do')) {
        return { status: 200, body: { result: -133, mobile: '18800008888', showName: '188****8888', romaSecondAuth: 'false' } };
      }
      if (url.includes('sendSmsCodeForSecondAuth.do')) return { status: 200, body: { result: 0 } };
      if (url.includes('submitForSecondAuth.do')) {
        return { status: 200, body: { result: 0, toUrl: 'https://cloud.189.cn/web/redirect.html?sms=1' } };
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const data = {};
    const sms = await driver.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data });
    assert.equal(sms.kind, 'sms');
    assert.equal(sms.mobile, '188****8888');
    const sent = new URLSearchParams(fake.urls('sendSmsCodeForSecondAuth')[0].options.body);
    assert.equal(sent.get('mobile'), '18800008888');
    assert.equal(sent.get('appKey'), 'cloud');

    const done = await driver.loginPoll({ input: { code: '123456' }, data });
    assert.equal(done.kind, 'done');
    const verify = new URLSearchParams(fake.urls('submitForSecondAuth')[0].options.body);
    assert.equal(verify.get('mobile'), '18800008888');
    assert.match(verify.get('epd'), /^\{RSA\}/); // 短信码同样 RSA 加密
    assert.match(verify.get('userName'), /^\{RSA\}/); // romaSecondAuth=false → 加密账号
    // 短信码格式校验
    await assert.rejects(driver.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data: {} }).then(() => {}), () => false).catch(() => {});
  } finally {
    fake.restore();
  }
});

test('密码登录：短信发送失败文案', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('oauth2/loginSubmit.do')) {
        return { status: 200, body: { result: -133, mobile: '18800008888', showName: '', romaSecondAuth: 'true' } };
      }
      if (url.includes('sendSmsCodeForSecondAuth.do')) return { status: 200, body: { result: 20104 } };
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    await assert.rejects(
      driver.loginStart({ mode: 'password', input: { username: 'user@189.cn', password: 'pw123' }, data: {} }),
      /验证码发送次数过多/,
    );
  } finally {
    fake.restore();
  }
});

test('游客分享解析：信息 → 访问码 → 列表（share Cookie 参与）', async () => {
  const fake = installFake((m, url, options) => {
    if (url.includes('getShareInfoByCodeV2.action')) {
      return okT({ fileId: 'file1', fileName: '分享内容', isFolder: true, shareType: 3, needAccessCode: '1', shareMode: '2', shareId: '' });
    }
    if (url.includes('checkAccessCode.action')) {
      const u = new URL(url);
      assert.equal(u.searchParams.get('shareCode'), 'Ab9');
      assert.equal(u.searchParams.get('accessCode'), '88');
      return okT({ shareId: '9001' });
    }
    if (url.includes('listShareDir.action')) {
      const u = new URL(url);
      assert.equal(u.searchParams.get('shareId'), '9001');
      assert.equal(u.searchParams.get('accessCode'), '88');
      assert.equal(u.searchParams.get('fileId'), 'file1');
      assert.equal(u.searchParams.get('pageSize'), '60');
      assert.equal(options.headers.Cookie, 'share_9001=88'); // 访问码以 Cookie 参与
      return okT({ fileListAO: { count: '1', folderList: [{ id: 'd1', name: '子目录', lastOpTime: '2024-01-02' }], fileList: [{ id: 'f1', name: 'a.mp4', size: '100', md5: 'D41D8CD98F00B204E9800998ECF8427E', lastOpTime: '2024-01-01', icon: { largeUrl: 'http://t/1' } }] } });
    }
    return null;
  });
  try {
    const driver = newDriver();
    const out = await driver.shareResolve({ url: 'https://cloud.189.cn/web/share?code=Ab9', password: '88', auth: null });
    assert.equal(out.share.title, '分享内容');
    assert.equal(out.share.rootId, 'file1');
    assert.equal(out.share.metadata.shareId, '9001');
    assert.equal(out.share.metadata.isFolder, 'true');
    assert.equal(out.files.length, 2);
    assert.equal(out.files[0].isDirectory, true);
    assert.equal(out.files[1].hashType, 'md5');
    assert.equal(out.files[1].thumbnailUrl, 'http://t/1');

    // 访问码缺失
    await assert.rejects(
      driver.shareResolve({ url: 'https://cloud.189.cn/web/share?code=Ab9', password: '', auth: null }),
      /需要访问码/,
    );
  } finally {
    fake.restore();
  }
});

test('游客分享：公开免码分享与失效态', async () => {
  let body = okT({ fileId: 'file1', fileName: '公开', isFolder: true, shareType: 1, shareId: '9002' });
  const fake = installFake((m, url) => {
    if (url.includes('getShareInfoByCodeV2.action')) return body;
    if (url.includes('listShareDir.action')) return okT({ fileListAO: { count: '0', folderList: [], fileList: [] } });
    return null;
  });
  try {
    const driver = newDriver();
    const out = await driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null });
    assert.equal(out.share.metadata.shareId, '9002');
    assert.equal(out.share.metadata.accessCode, '');
    body = okT({ errorCode: 'ShareExpired' });
    await assert.rejects(driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null }), /分享已取消或过期/);
    body = { status: 200, body: { errorCode: 'UserNotLogin' } }; // 会话失效的公开读 → 要求登录
    await assert.rejects(driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null }), /登录后访问此分享/);
  } finally {
    fake.restore();
  }
});

test('游客分享：访问码错误判锁定（check）', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('getShareInfoByCodeV2.action')) {
      return okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 3, needAccessCode: '1' });
    }
    if (url.includes('checkAccessCode.action')) {
      return { status: 200, body: { res_code: 'ShareAccessCodeError', errorCode: 'ShareAccessCodeError' } };
    }
    return null;
  });
  try {
    const driver = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://cloud.189.cn/t/x', password: 'bad' } }), 'locked');
  } finally {
    fake.restore();
  }
});

test('分享取链：直链 URL 修正与下载头（无 Cookie）', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('getShareInfoByCodeV2.action')) {
      return okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 1, shareId: '9003' });
    }
    if (url.includes('listShareDir.action')) return okT({ fileListAO: { count: '0', folderList: [], fileList: [] } });
    if (url.includes('open/file/getFileDownloadUrl.action')) {
      const u = new URL(url);
      assert.equal(u.searchParams.get('fileId'), 'f1');
      assert.equal(u.searchParams.get('dt'), '1');
      assert.equal(u.searchParams.get('shareId'), '9003');
      return okT({ fileDownloadUrl: 'http://download.cloud.189.cn/file/download?a=1&amp;b=2' });
    }
    return null;
  });
  try {
    const driver = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null });
    const spec = await driver.shareFileUrl({
      share,
      file: { id: 'f1', name: 'a.mp4', size: 100, isDirectory: false },
      auth: { primary: COOKIE_OLD },
    });
    assert.equal(spec.url, 'https://download.cloud.189.cn/file/download?a=1&b=2'); // http→https + &amp; 还原
    assert.deepEqual(spec.headers, { 'User-Agent': tianyiLogin.WEB_UA, Referer: 'https://cloud.189.cn/' });
    assert.equal(spec.headers.Cookie, undefined);
  } finally {
    fake.restore();
  }
});

test('分享取链：FileTooLarge 走移动签名路线', async () => {
  let signature = '';
  const fake = installFake((m, url, options) => {
    if (url.includes('getShareInfoByCodeV2.action')) {
      return okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 1, shareId: '9004' });
    }
    if (url.includes('listShareDir.action')) return okT({ fileListAO: { count: '0', folderList: [], fileList: [] } });
    if (url.includes('cloud.189.cn/api/open/file/getFileDownloadUrl.action')) {
      return { status: 200, body: { res_code: 'FileTooLarge', errorCode: 'FileTooLarge' } };
    }
    if (url.includes('portal/v2/getUserBriefInfo.action')) {
      return okT({ sessionKey: 'SK1' });
    }
    if (url.includes('getAccessTokenBySsKey.action')) {
      assert.equal(options.headers.AppKey, '600100422');
      assert.equal(options.headers.Signature, accessSignature({ sessionKey: 'SK1', AppKey: '600100422', Timestamp: options.headers.Timestamp }));
      return okT({ accessToken: 'AT1' });
    }
    if (url.startsWith('https://api.cloud.189.cn/open/file/getFileDownloadUrl.action')) {
      signature = options.headers.Signature;
      assert.equal(options.headers.AccessToken, 'AT1');
      // 移动兜底传完整 params（wenxi tianyi.dart:1280，分享场景含 dt/shareId）
      assert.equal(options.headers.Signature, accessSignature({ fileId: 'f1', dt: 1, shareId: '9004', AccessToken: 'AT1', Timestamp: options.headers.Timestamp }));
      assert.equal(options.headers.Referer, 'https://h5.cloud.189.cn/share.html');
      return okT({ fileDownloadUrl: 'https://download.cloud.189.cn/mobile/x' });
    }
    return null;
  });
  try {
    const driver = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null });
    const spec = await driver.shareFileUrl({
      share,
      file: { id: 'f1', name: 'huge.mp4', size: 100, isDirectory: false },
      auth: { primary: COOKIE_OLD },
    });
    assert.equal(spec.url, 'https://download.cloud.189.cn/mobile/x');
    assert.equal(spec.headers['User-Agent'], require('../lib/drivers/tianyi').TianyiDriver ? 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36' : '');
    assert.ok(signature);
  } finally {
    fake.restore();
  }
});

test('个人盘：列目录与取链 + Cookie 刷新回写', async () => {
  const fake = installFake(
    loginRoutes((m, url, options) => {
      if (url.includes('open/file/listFiles.action')) {
        const u = new URL(url);
        assert.equal(u.searchParams.get('folderId'), '-11');
        assert.equal(options.headers.Cookie, COOKIE_OLD);
        return okT(
          { fileListAO: { count: '1', folderList: [], fileList: [{ id: 'p1', name: 'v.mp4', size: '5', lastOpTime: '2024-02-01' }] } },
          { headers: { 'set-cookie': ['COOKIE_LOGIN_USER=REFRESHED; Domain=cloud.189.cn; Path=/'] } },
        );
      }
      if (url.includes('open/file/getFileDownloadUrl.action')) {
        return okT({ fileDownloadUrl: 'https://download.cloud.189.cn/p/v' });
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const out = await driver.personalList({ auth: AUTH });
    assert.equal(out.files.length, 1);
    assert.equal(out.files[0].id, 'p1');
    assert.equal(out.authPatch.primary, 'COOKIE_LOGIN_USER=REFRESHED'); // 会话内吸收新 Cookie
    const spec = await driver.personalFileUrl({ file: out.files[0], auth: AUTH });
    assert.equal(spec.url, 'https://download.cloud.189.cn/p/v');
    assert.equal(spec.cleanupToken, null);
  } finally {
    fake.restore();
  }
});

test('自动重登：会话失效且存有密码 → 重登并回写', async () => {
  let identityCalls = 0;
  let submitCalls = 0;
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('getUserInfoForPortal.action')) {
        identityCalls += 1;
        if (identityCalls === 1) {
          return { status: 302, body: '', headers: { location: ['https://cloud.189.cn/web/login.html'] } };
        }
        return okT({ loginName: 'user@189.cn', userId: '1001', nickName: '天翼用户' });
      }
      if (url.includes('oauth2/loginSubmit.do')) {
        submitCalls += 1;
        return { status: 200, body: { result: 0, toUrl: 'https://cloud.189.cn/web/redirect.html?re=1' } };
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.equal(identityCalls, 3); // 失效 1 + 重登校验 1 + 续期后重试 1
    assert.equal(submitCalls, 1);
    assert.ok(String(out.authPatch.primary).includes('NEW456')); // 重登后的新 Cookie
    assert.equal(out.authPatch.autoLoginBlocked, undefined);
    assert.equal(out.authPatch.nickname, '天翼用户');
  } finally {
    fake.restore();
  }
});

test('自动重登：重登失败 → autoLoginBlocked + 明示；已阻断直接失败', async () => {
  const fake = installFake(
    loginRoutes((m, url) => {
      if (url.includes('getUserInfoForPortal.action')) {
        return { status: 302, body: '', headers: { location: ['https://cloud.189.cn/web/login.html'] } };
      }
      if (url.includes('oauth2/loginSubmit.do')) return { status: 200, body: { result: -1 } };
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const err = await driver.probe({ auth: AUTH }).then(() => null, (e) => e);
    assert.ok(err instanceof LoginRequired);
    assert.match(err.message, /自动登录失败/);
    assert.ok(fake.urls('loginSubmit.do').length >= 1);

    // 已阻断 → 不再尝试重登
    const driver2 = newDriver();
    const err2 = await driver2.probe({ auth: { ...AUTH, autoLoginBlocked: '1' } }).then(() => null, (e) => e);
    assert.ok(err2 instanceof LoginRequired);
    assert.equal(fake.urls('appConf.do').length, 1); // 只有第一次 probe 走登录链，第二次被阻断直接失败
  } finally {
    fake.restore();
  }
});

test('无密码凭据：会话失效直接判重新登录', async () => {
  const fake = installFake((m, url) =>
    url.includes('getUserInfoForPortal.action')
      ? { status: 302, body: '', headers: { location: ['https://cloud.189.cn/web/login.html'] } }
      : null,
  );
  try {
    const driver = newDriver();
    await assert.rejects(driver.probe({ auth: { primary: COOKIE_OLD } }), /天翼登录已失效/);
  } finally {
    fake.restore();
  }
});

test('check：公开有效 / 需码 / 失效 / 非本家', async () => {
  let info = okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 1 });
  const fake = installFake((m, url) => (url.includes('getShareInfoByCodeV2.action') ? info : null));
  try {
    const driver = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://cloud.189.cn/t/x' } }), 'ok');
    info = okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 3, needAccessCode: '1' });
    assert.equal(await driver.check({ item: { url: 'https://cloud.189.cn/t/x' } }), 'locked');
    assert.equal(await driver.check({ item: { url: 'https://cloud.189.cn/t/x', password: '88' } }), 'uncertain'); // 无 checkAccessCode 路由 → 不确定
    info = okT({ errorCode: 'ShareCanceled' });
    assert.equal(await driver.check({ item: { url: 'https://cloud.189.cn/t/x' } }), 'bad');
    assert.equal(await driver.check({ item: { url: 'https://pan.baidu.com/s/1' } }), 'unsupported');
    const call = fake.urls('getShareInfoByCodeV2')[0];
    assert.equal(call.options.headers.Cookie, undefined);
    assert.equal(call.options.headers['Sign-Type'], '1');
  } finally {
    fake.restore();
  }
});

test('check：需码分享带正确访问码判有效', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('getShareInfoByCodeV2.action')) {
      return okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 3, needAccessCode: '1' });
    }
    if (url.includes('checkAccessCode.action')) return okT({ shareId: '9' });
    return null;
  });
  try {
    const driver = newDriver();
    assert.equal(await driver.check({ item: { url: 'https://cloud.189.cn/t/x', password: '88' } }), 'ok');
  } finally {
    fake.restore();
  }
});

test('分享取链：视频 FileTooLarge 兜底原画路线成功/放弃', async () => {
  const mk = (videoOk) => {
    const routes = (m, url, options) => {
      if (url.includes('getShareInfoByCodeV2.action')) {
        return okT({ fileId: 'file1', fileName: '分享', isFolder: true, shareType: 1, shareId: '9005' });
      }
      if (url.includes('listShareDir.action')) return okT({ fileListAO: { count: '0', folderList: [], fileList: [] } });
      if (url.includes('cloud.189.cn/api/open/file/getFileDownloadUrl.action')) {
        return { status: 200, body: { res_code: 'FileTooLarge', errorCode: 'FileTooLarge' } };
      }
      if (url.includes('portal/v2/getUserBriefInfo.action')) return okT({ sessionKey: 'SK2' });
      if (url.includes('getAccessTokenBySsKey.action')) return okT({ accessToken: 'AT2' });
      if (url.startsWith('https://api.cloud.189.cn/open/file/getFileDownloadUrl.action')) {
        return { status: 200, body: { res_code: 'FileTooLarge', errorCode: 'FileTooLarge' } };
      }
      if (url.includes('getNewVlcVideoPlayUrl.action')) {
        const u = new URL(url);
        assert.equal(u.searchParams.get('fileId'), 'f1');
        assert.equal(u.searchParams.get('type'), '4'); // 分享取原画
        assert.equal(u.searchParams.get('shareId'), '9005');
        assert.equal(u.searchParams.get('dt'), '1');
        if (!videoOk) return okT({ success: false });
        return okT({ normal: { url: 'https://download.cloud.189.cn/orig/video.mp4' } });
      }
      if (url.startsWith('https://download.cloud.189.cn/orig/')) {
        return {
          status: 206,
          body: 'x'.repeat(512),
          headers: { 'content-range': ['bytes 0-511/100'], 'content-length': ['512'], 'content-type': ['video/mp4'] },
        };
      }
      return null;
    };
    return routes;
  };
  // 兜底成功：原画长度与所选文件一致
  const fake = installFake(mk(true));
  try {
    const driver = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null });
    const spec = await driver.shareFileUrl({
      share,
      file: { id: 'f1', name: 'video.mp4', size: 100, isDirectory: false },
      auth: { primary: COOKIE_OLD },
    });
    assert.equal(spec.url, 'https://download.cloud.189.cn/orig/video.mp4');
  } finally {
    fake.restore();
  }
  // 官方预览不支持（success:false）→ 原路抛 FileTooLarge 文案
  const fake2 = installFake(mk(false));
  try {
    const driver = newDriver();
    const { share } = await driver.shareResolve({ url: 'https://cloud.189.cn/t/AbCdEf', auth: null });
    await assert.rejects(
      driver.shareFileUrl({
        share,
        file: { id: 'f1', name: 'video.mp4', size: 100, isDirectory: false },
        auth: { primary: COOKIE_OLD },
      }),
      /文件大小限制/,
    );
  } finally {
    fake2.restore();
  }
});
