'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { QuarkDriver } = require('../lib/drivers/quark');
const { installFake, ok, COOKIE } = require('./helpers');

const FIXED = 1_700_000_000_000;
const newDriver = () => new QuarkDriver({ now: () => FIXED });

/** 票据换 Cookie + 账号校验的公共路由。 */
function exchangeRoutes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.startsWith('https://pan.quark.cn/account/info')) {
      return { status: 200, body: { success: true, data: { uid: 'u1', nickname: '昵称' } }, headers: { 'set-cookie': ['__pus=P; Domain=.quark.cn; Path=/'] } };
    }
    if (url.startsWith('https://drive-pc.quark.cn/1/clouddrive/config')) {
      return { status: 200, body: { status: 200, code: 0, data: {} }, headers: { 'set-cookie': ['__puus=U; Domain=.quark.cn; Path=/'] } };
    }
    if (url.includes('/1/clouddrive/member')) return ok({ nickname: '昵称', use_capacity: '1', total_capacity: '2' });
    return null;
  };
}

test('扫码登录：取码 → 待确认 → 已确认 → 票据换 Cookie', async () => {
  let polls = 0;
  const fake = installFake(
    exchangeRoutes((m, url) => {
      if (url.includes('/cas/ajax/getTokenForQrcodeLogin')) return { status: 200, body: { status: 2000000, data: { members: { token: 'QRTOKEN' } } } };
      if (url.includes('/cas/ajax/getServiceTicketByQrcodeToken')) {
        polls += 1;
        return polls === 1
          ? { status: 200, body: { status: 50004001 } }
          : { status: 200, body: { status: 2000000, data: { members: { service_ticket: 'TICKET' } } } };
      }
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'qrcode', input: {}, data });
    assert.equal(step.kind, 'qrcode');
    assert.match(step.content, /^https:\/\/su\.quark\.cn\/4_eMHBJ\?token=QRTOKEN&client_id=532&ssb=weblogin/);
    assert.equal(step.expiresAt, FIXED + 180000);

    const pending = await driver.loginPoll({ input: {}, data });
    assert.equal(pending.pending, true);

    const done = await driver.loginPoll({ input: {}, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'qrCookie');
    assert.equal(done.credentials.primary, COOKIE);
    assert.equal(done.credentials.quarkSessionRefreshedAt, String(FIXED));
    assert.equal(done.account.name, '昵称');

    const pollCalls = fake.urls('getServiceTicketByQrcodeToken');
    assert.notEqual(new URL(pollCalls[0].url).searchParams.get('request_id'), new URL(pollCalls[1].url).searchParams.get('request_id'));
    assert.match(fake.urls('account/info')[0].options.headers['User-Agent'], /QuarkPC\/6\.0\.8\.649/);
    assert.match(fake.urls('clouddrive/config')[0].options.headers['User-Agent'], /quark-cloud-drive\/2\.5\.20/);
  } finally {
    fake.restore();
  }
});

test('扫码登录：二维码过期', async () => {
  const fake = installFake((m, url) => {
    if (url.includes('getTokenForQrcodeLogin')) return { status: 200, body: { status: 2000000, data: { members: { token: 'QRTOKEN' } } } };
    if (url.includes('getServiceTicketByQrcodeToken')) return { status: 200, body: { status: 50004002 } };
    return null;
  });
  try {
    const driver = newDriver();
    const data = {};
    await driver.loginStart({ mode: 'qrcode', input: {}, data });
    await assert.rejects(driver.loginPoll({ input: {}, data }), /二维码已过期/);
  } finally {
    fake.restore();
  }
});

test('短信登录：验证凭证 → 发短信 → 验证码 → 完成', async () => {
  const fake = installFake(
    exchangeRoutes((m, url, options) => {
      if (url.includes('/cas/custom/login/sendSmsCode')) return { status: 200, body: { status: 2000000 } };
      if (url.includes('/cas/custom/login/commit')) return { status: 200, body: { status: 20000, data: 'TICKET' } };
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const data = {};
    const web = await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    assert.equal(web.kind, 'web');
    assert.equal(web.web.url, 'https://uop.quark.cn/cas/custom/login?custom_login_type=mobile&client_id=532&display=pc');
    assert.equal(web.web.capture, 'script');
    assert.match(web.web.script, /AliyunCaptchaV2/);

    await assert.rejects(
      driver.loginPoll({ input: { webResult: { value: '{"captcha_data":"c"}' } }, data }),
      /安全验证未完成/,
    );

    const sms = await driver.loginPoll({
      input: {
        webResult: {
          value: JSON.stringify({ captcha_data: 'CD', scene_v2: 'SV', sig: 'SIG', nc_scene: 'nvc_login' }),
          cookies: '__csrf=1',
        },
      },
      data,
    });
    assert.equal(sms.kind, 'sms');
    assert.equal(sms.mobile, '138****8000');
    assert.equal(sms.expiresAt, FIXED + 600000);
    const sent = new URLSearchParams(fake.urls('sendSmsCode')[0].options.body);
    assert.equal(sent.get('login_name'), '13800138000');
    assert.equal(sent.get('captcha_data'), 'CD');
    assert.equal(sent.get('scene_v2'), 'SV');
    assert.equal(sent.get('scene'), 'nvc_login');

    const done = await driver.loginPoll({ input: { code: '1234' }, data });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.authType, 'smsCookie');
    assert.equal(done.credentials.username, '13800138000');
    const commit = new URLSearchParams(fake.urls('commit')[0].options.body);
    assert.equal(commit.get('sms_code'), '1234');
    assert.equal(commit.get('transmission_mode'), 'pm');
    assert.equal(commit.get('sig'), 'SIG');
  } finally {
    fake.restore();
  }
});

test('短信登录：验证码被明确拒绝才回退滑块，验证码错误明示', async () => {
  let sends = 0;
  const fake = installFake(
    exchangeRoutes((m, url) => {
      if (url.includes('sendSmsCode')) {
        sends += 1;
        return { status: 200, body: { status: sends === 1 ? 20180001 : 2000000 } };
      }
      if (url.includes('commit')) return { status: 200, body: { status: 40001 } };
      return undefined;
    }),
  );
  try {
    const driver = newDriver();
    const data = {};
    await driver.loginStart({ mode: 'sms', input: { mobile: '13800138000' }, data });
    const webResult = { value: JSON.stringify({ captcha_data: 'CD', scene_v2: 'SV' }), cookies: '' };
    const again = await driver.loginPoll({ input: { webResult }, data });
    assert.equal(again.kind, 'web');
    assert.match(again.web.script, /true && sdk\.captchaInstance && !state\.slider/);
    const sms = await driver.loginPoll({ input: { webResult }, data });
    assert.equal(sms.kind, 'sms');
    assert.equal(sends, 2);
    await assert.rejects(driver.loginPoll({ input: { code: '0000' }, data }), /短信验证码错误/);
    await assert.rejects(driver.loginPoll({ input: { code: '12' }, data }), /4位短信验证码/);
  } finally {
    fake.restore();
  }
});

test('登录入口校验：手机号格式与不支持的登录方式', async () => {
  const driver = newDriver();
  await assert.rejects(driver.loginStart({ mode: 'sms', input: { mobile: '123' }, data: {} }), /正确的手机号/);
  await assert.rejects(driver.loginStart({ mode: 'face', input: {}, data: {} }), /不支持该登录方式/);
});
