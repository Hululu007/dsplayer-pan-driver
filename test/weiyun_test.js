'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { WeiyunDriver, CAPTURE_SCRIPT, DESKTOP_UA, personalCloudDate, plausibleWeiyun, weiyunFields, cookieTokenInfo } = require('../lib/drivers/weiyun');
const { LoginRequired, AppError } = require('../lib/core/errors');
const { installFake } = require('./helpers');
const uaPool = require('../lib/core/ua_pool');

const FIXED = 1_700_000_000_000;
const WEB = 'https://www.weiyun.com';
// token_type 1 形态的 Cookie（weiyun.dart:36 tokenInfo 分支 '1'）
const COOKIE = 'openid=O; access_token=T; wy_appid=A';
const AUTH = { primary: COOKIE };

const newDriver = () => new WeiyunDriver({ now: () => FIXED });

/** 微云信封（weiyun.dart:277 _response：data.rsp_header/rsp_body → RspMsg_body.<name>MsgRsp_body）。 */
function envelope(name, body) {
  return {
    data: {
      rsp_header: { retcode: 0 },
      rsp_body: {
        RspMsg_body: {
          [`.weiyun.${name}MsgRsp_body`]: body,
        },
      },
    },
  };
}

const USER_INFO = { uin: '123', main_dir_key: 'ROOTKEY', nick_name: '微云昵称', used_space: 100, total_space: 200 };

/** 探活 + 账号接口的公共路由。 */
function baseRoutes(extra) {
  return (method, url, options, index) => {
    const hit = extra ? extra(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url === `${WEB}/disk`) {
      // weiyun.dart:97 _touch：探活吸收 wyctoken
      return { status: 200, body: '<html></html>', headers: { 'set-cookie': ['wyctoken=WYCTOKEN; Path=/; Domain=.weiyun.com'] } };
    }
    if (url.includes('/webapp/json/weiyunQdiskClient/DiskUserInfoGet')) {
      return { status: 200, body: envelope('DiskUserInfoGet', USER_INFO) };
    }
    return null;
  };
}

function payloadOf(call) {
  const outer = JSON.parse(call.options.body);
  return { header: JSON.parse(outer.req_header), body: JSON.parse(outer.req_body) };
}

test('meta / check / 分享接口不支持', async () => {
  const driver = newDriver();
  const meta = driver.meta();
  assert.equal(meta.id, 'weiyun');
  assert.equal(meta.label, '腾讯微云');
  assert.equal(meta.supportsShare, false);
  assert.equal(meta.shareRequiresAccount, true);
  assert.equal(meta.downloadRequiresAccount, true);
  assert.equal(meta.probeable, false);
  assert.deepEqual(meta.loginModes, ['web', 'cookie']);
  assert.equal(await driver.check({ item: { url: 'https://share.weiyun.com/abcd' } }), 'unsupported');
  await assert.rejects(driver.shareResolve({ url: 'https://share.weiyun.com/abcd' }), (e) => {
    assert.ok(e instanceof AppError);
    assert.equal(e.code, 'unsupported_share');
    assert.match(e.message, /暂不支持分享解析/);
    return true;
  });
  await assert.rejects(driver.shareList({ share: {} }), /暂不支持分享解析/);
  await assert.rejects(driver.shareFileUrl({ share: {}, file: {} }), /暂不支持分享解析/);
});

test('shareId：仅 share.weiyun.com 短链', () => {
  const driver = newDriver();
  assert.equal(driver.shareId('https://share.weiyun.com/5KZ9abcd'), '5KZ9abcd');
  assert.equal(driver.shareId('https://share.weiyun.com/s/5KZ9abcd'), '5KZ9abcd');
  assert.equal(driver.shareId('https://www.weiyun.com/disk'), null);
  assert.equal(driver.shareId('https://pan.baidu.com/s/1'), null);
});

test('plausible / normalize：三种 Cookie 形态与捕获 JSON', () => {
  const driver = newDriver();
  // auth.dart:380-388 的四个分支
  assert.equal(driver.plausible(COOKIE), true);
  assert.equal(driver.plausible('weiyun_qq_openid=Q'), true);
  assert.equal(driver.plausible('weiyun_wx_openid=W'), true);
  assert.equal(driver.plausible('p_skey=PS; uin=U1'), true);
  assert.equal(driver.plausible('other=1'), false);
  assert.equal(driver.plausible(''), false);
  // 捕获 JSON：tokenInfo + csrf 齐备即 _weiyunRequestReady（auth.dart:393）
  const captured = JSON.stringify({
    cookie: 'other=1',
    tokenInfo: { token_type: 1, login_key_type: 192 },
    csrf: 'CSRFVALUE',
  });
  assert.equal(driver.plausible(captured), true);
  assert.equal(plausibleWeiyun(JSON.stringify({ cookie: 'other=1', tokenInfo: { token_type: 1, login_key_type: 192 } })), false);
  // normalize 重建捕获 JSON：非法字段丢弃（weiyun_web_login.dart:85 encode）
  const normalized = driver.normalize(
    JSON.stringify({
      cookie: COOKIE,
      tokenInfo: { token_type: '2', login_key_type: '1540', env_id: 'bad!' },
      csrf: 'BAD CSRF!',
    }),
  );
  const rebuilt = JSON.parse(normalized);
  assert.equal(rebuilt.cookie, COOKIE);
  assert.deepEqual(rebuilt.tokenInfo, { token_type: 2, login_key_type: 1540 });
  assert.equal(rebuilt.csrf, undefined);
  assert.equal(driver.normalize(' Cookie: openid=O; access_token=T; wy_appid=A '), COOKIE);
  assert.throws(() => driver.normalize('junk'), /请粘贴微云登录后的完整 Cookie/);
  // weiyunFields：候选凭据字段（auth.dart:468）
  const fields = weiyunFields(JSON.stringify({ cookie: COOKIE, tokenInfo: { token_type: 1, login_key_type: 192 }, csrf: 'CSRFVALUE' }));
  assert.equal(fields.primary, COOKIE);
  assert.deepEqual(JSON.parse(fields.weiyunTokenInfo), { token_type: 1, login_key_type: 192 });
  assert.equal(fields.weiyunCsrf, 'CSRFVALUE');
});

test('cookieTokenInfo：Cookie 名静态分派', () => {
  assert.deepEqual(cookieTokenInfo({ openid: 'O', access_token: 'T', wy_appid: 'A' }), {
    token_type: 1,
    openid: 'O',
    open_appid: 'A',
    access_token: 'T',
    login_key_type: 192,
    login_key_value: 'T',
  });
  assert.deepEqual(cookieTokenInfo({ weiyun_wx_openid: 'W' }), { token_type: 3, login_key_type: 1540, openid: 'W' });
  assert.deepEqual(cookieTokenInfo({ p_skey: 'PS' }), { token_type: 0, login_key_type: 27, login_key_value: 'PS', openid: '' });
});

test('personalCloudDate：时间戳与紧凑日期格式化', () => {
  assert.match(personalCloudDate('1700000000'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.match(personalCloudDate('1700000000.5'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}$/);
  assert.match(personalCloudDate('20240506'), /^\d{4}-\d{2}-\d{2}$/);
  assert.equal(personalCloudDate('2024-05-06 07:08:09'), '2024-05-06 07:08:09');
  assert.equal(personalCloudDate('relative-label'), 'relative-label');
});

test('网页登录：采集脚本形态 → webResult 组装 → done 凭据', async () => {
  const fake = installFake(baseRoutes());
  try {
    const driver = newDriver();
    const data = {};
    const step = await driver.loginStart({ mode: 'web', input: {}, data });
    assert.equal(step.kind, 'web');
    assert.equal(step.web.url, `${WEB}/disk`);
    assert.equal(step.web.capture, 'script');
    assert.equal(step.web.scriptIntervalMs, 500);
    assert.equal(step.web.userAgent, DESKTOP_UA);
    // 捕获脚本：拦截 /webapp/json/ 请求体（weiyun_web_login.dart:113-167 改写）
    assert.match(step.web.script, /__dsPanWeiyunLogin/);
    assert.match(step.web.script, /\/webapp\/json\//);
    assert.match(step.web.script, /g_tk/);
    assert.deepEqual(step.web.clearCookieDomains, ['https://ssl.ptlogin2.weiyun.com', 'https://open.weixin.qq.com']);

    const done = await driver.loginPoll({
      input: {
        webResult: {
          value: JSON.stringify({
            tokenInfo: { token_type: 1, openid: 'O', access_token: 'T', login_key_type: 192, login_key_value: 'T' },
            requestHeader: { uin: '123', user_flag: 1 },
            csrf: 'CSRFVALUE',
            cookie: 'p_skey=PS; uin=U1',
          }),
          cookies: 'openid=O; access_token=T; wy_appid=A',
        },
      },
      data,
    });
    assert.equal(done.kind, 'done');
    assert.equal(done.credentials.primary, 'openid=O; access_token=T; wy_appid=A; p_skey=PS; uin=U1');
    assert.deepEqual(JSON.parse(done.credentials.weiyunTokenInfo), {
      token_type: 1,
      openid: 'O',
      access_token: 'T',
      login_key_type: 192,
      login_key_value: 'T',
    });
    assert.deepEqual(JSON.parse(done.credentials.weiyunRequestHeader), { uin: '123', user_flag: 1 });
    assert.equal(done.credentials.weiyunCsrf, 'CSRFVALUE');
    assert.deepEqual(done.account, { name: '微云昵称', used: 100, total: 200 });
    // 捕获齐备（observed=true）时不再探活（weiyun.dart:186 observed）
    assert.equal(fake.urls(`${WEB}/disk`).length, 0);
    const call = fake.urls('/DiskUserInfoGet')[0];
    assert.equal(new URL(call.url).searchParams.get('g_tk'), 'CSRFVALUE');
    // 请求头 UA 走 UA 池（CloudBrowserUa 只替换普通浏览器 UA）
    assert.notEqual(call.options.headers['User-Agent'], DESKTOP_UA);
    assert.ok(uaPool.pooled(call.options.headers['User-Agent']));
    assert.equal(call.options.headers.Referer, `${WEB}/disk`);
    assert.equal(call.options.headers.Origin, WEB);
    assert.equal(call.options.headers.Cookie, done.credentials.primary);
  } finally {
    fake.restore();
  }
});

test('网页登录：采集不完整回 web step 重采', async () => {
  const driver = newDriver();
  const again = await driver.loginPoll({ input: { webResult: { value: '', cookies: 'other=1' } }, data: { mode: 'web' } });
  assert.equal(again.kind, 'web');
});

test('probe：探活补 wyctoken → 账号接口 → authPatch', async () => {
  const fake = installFake(baseRoutes());
  try {
    const driver = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.deepEqual(out.account, { name: '微云昵称', used: 100, total: 200 });
    // Cookie 吸收 wyctoken（weiyun.dart:67 _absorb）+ userId/rootId/csrfCheckedAt 回填
    assert.equal(out.authPatch.primary, `${COOKIE}; wyctoken=WYCTOKEN`);
    assert.equal(out.authPatch.userId, '123');
    assert.equal(out.authPatch.rootId, 'ROOTKEY');
    assert.equal(out.authPatch.csrfCheckedAt, String(FIXED));

    const disk = fake.urls(`${WEB}/disk`)[0];
    assert.equal(disk.method, 'GET');
    assert.equal(disk.options.headers.Cookie, COOKIE);
    assert.equal(disk.options.headers.Referer, `${WEB}/disk`);
    assert.ok(uaPool.pooled(disk.options.headers['User-Agent']));

    const call = fake.urls('/DiskUserInfoGet')[0];
    assert.equal(new URL(call.url).searchParams.get('cmd'), '2201');
    assert.equal(new URL(call.url).searchParams.get('g_tk'), 'WYCTOKEN');
    const { header, body } = payloadOf(call);
    // weiyun.dart:229 req_header / 245 req_body 信封
    assert.equal(header.cmd, 2201);
    assert.equal(header.appid, 30013);
    assert.equal(header.seq, Math.trunc(FIXED / 1000));
    assert.equal(header.user_flag, 1);
    assert.equal(header.wx_openid, 'O');
    assert.equal(header.qq_openid, null);
    assert.deepEqual(body.ReqMsg_body.ext_req_head.token_info, {
      token_type: 1,
      openid: 'O',
      open_appid: 'A',
      access_token: 'T',
      login_key_type: 192,
      login_key_value: 'T',
    });
    assert.deepEqual(body.ReqMsg_body.ext_req_head.language_info, { language_type: 2052 });
    assert.deepEqual(body.ReqMsg_body['.weiyun.DiskUserInfoGetMsgReq_body'], {
      is_get_upload_flow_flag: false,
      is_get_high_speed_flow_info: false,
      is_get_weiyun_flag: false,
      is_get_space_clean_info: false,
      is_get_user_reward_info: false,
    });
    await assert.rejects(driver.probe({ auth: null }), LoginRequired);
  } finally {
    fake.restore();
  }
});

test('登录失效：探活失败且无 refresh_token → 重新网页登录', async () => {
  const fake = installFake((method, url) => (url === `${WEB}/disk` ? { status: 404, body: 'gone' } : null));
  try {
    const driver = newDriver();
    await assert.rejects(driver.probe({ auth: AUTH }), LoginRequired);
    await assert.rejects(driver.probe({ auth: AUTH }), /微云登录已失效，请重新网页登录/);
  } finally {
    fake.restore();
  }
});

test('微信续期：token_type 1 且有 refresh_token 时走 sns/oauth2/refresh_token', async () => {
  let disks = 0;
  const fake = installFake((method, url) => {
    if (url === `${WEB}/disk`) {
      disks += 1;
      return disks === 1
        ? { status: 404, body: 'gone' }
        : { status: 200, body: '<html></html>', headers: { 'set-cookie': ['wyctoken=WYCTOKEN; Path=/; Domain=.weiyun.com'] } };
    }
    if (url.startsWith('https://api.weixin.qq.com/sns/oauth2/refresh_token')) {
      // weiyun.dart:124-142：微信侧刷新 access_token
      return { status: 200, body: { errcode: 0, access_token: 'T2', refresh_token: 'R2', openid: 'O' } };
    }
    if (url.includes('/DiskUserInfoGet')) return { status: 200, body: envelope('DiskUserInfoGet', USER_INFO) };
    return null;
  });
  try {
    const driver = newDriver();
    const auth = { primary: `${COOKIE}; refresh_token=R1` };
    const out = await driver.probe({ auth });
    assert.equal(out.ok, true);
    const refresh = fake.urls('https://api.weixin.qq.com/sns/oauth2/refresh_token')[0];
    const q = new URL(refresh.url).searchParams;
    assert.equal(q.get('grant_type'), 'refresh_token');
    assert.equal(q.get('appid'), 'A');
    assert.equal(q.get('refresh_token'), 'R1');
    const secondDisk = fake.urls(`${WEB}/disk`)[1];
    // 合并后的 Cookie 键序保持原位（weiyun.dart:93-94 values[key] = ...）
    assert.equal(secondDisk.options.headers.Cookie, 'openid=O; access_token=T2; wy_appid=A; refresh_token=R2');
    assert.equal(out.authPatch.primary.includes('access_token=T2'), true);
    assert.equal(out.authPatch.primary.includes('refresh_token=R2'), true);
    // 刷新成功后清空捕获缓存（weiyun.dart:150-156）
    assert.equal(out.authPatch.weiyunTokenInfo, '');
    assert.equal(out.authPatch.weiyunCsrf, '');
  } finally {
    fake.restore();
  }
});

test('微信续期失败：openid 不一致 / 凭据含非法字符 → 重新网页登录', async () => {
  const fake = installFake((method, url) => {
    if (url === `${WEB}/disk`) return { status: 404, body: 'gone' };
    if (url.startsWith('https://api.weixin.qq.com/sns/oauth2/refresh_token')) {
      return { status: 200, body: { errcode: 0, access_token: 'T2', refresh_token: 'R2', openid: 'OTHER' } };
    }
    return null;
  });
  try {
    const driver = newDriver();
    await assert.rejects(driver.probe({ auth: { primary: `${COOKIE}; refresh_token=R1` } }), /微云微信登录已失效/);
  } finally {
    fake.restore();
  }
});

test('账号接口 401：刷新会话后重试一次', async () => {
  let userCalls = 0;
  const fake = installFake(baseRoutes((method, url) => {
    if (url.includes('/DiskUserInfoGet')) {
      userCalls += 1;
      return userCalls === 1 ? { status: 401, body: 'expired' } : { status: 200, body: envelope('DiskUserInfoGet', USER_INFO) };
    }
    return undefined;
  }));
  try {
    const driver = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.equal(out.ok, true);
    assert.equal(userCalls, 2);
  } finally {
    fake.restore();
  }
});

test('业务失败码透出：retcode 非 0 带原文案', async () => {
  const fake = installFake((method, url) => {
    if (url === `${WEB}/disk`) {
      return { status: 200, body: '<html></html>', headers: { 'set-cookie': ['wyctoken=WYCTOKEN; Path=/; Domain=.weiyun.com'] } };
    }
    if (url.includes('/DiskUserInfoGet')) {
      // 显式 retcode 50000（weiyun.dart:296 status）
      return {
        status: 200,
        body: { data: { rsp_header: { retcode: 50000 }, rsp_body: { RspMsg_body: {} } } },
      };
    }
    return null;
  });
  try {
    const driver = newDriver();
    await assert.rejects(driver.probe({ auth: AUTH }), /微云请求失败（50000）/, );
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：分页 start 递增、finish_flag 计数校验、文件项形态', async () => {
  let listCalls = 0;
  const fake = installFake((method, url) => {
    if (url.includes('/webapp/json/weiyunQdisk/DiskDirList')) {
      listCalls += 1;
      if (listCalls === 1) {
        // weiyun.dart:392-469：dir_list + file_list，finish_flag=false 翻页
        return {
          status: 200,
          body: envelope('DiskDirList', {
            pdir_key: 'DIRKEY',
            dir_list: [
              { dir_key: 'D1', dir_name: '文件夹', dir_mtime: '1700000000' },
              { dir_key: 'D2', dir_name: '重复目录', dir_mtime: '1700000000' },
            ],
            file_list: [],
            finish_flag: false,
          }),
        };
      }
      return {
        status: 200,
        body: envelope('DiskDirList', {
          pdir_key: 'DIRKEY',
          dir_list: [{ dir_key: 'D1', dir_name: '文件夹', dir_mtime: '1700000000' }],
          file_list: [
            {
              file_id: 'F1',
              filename: 'a.mp4',
              file_size: 123,
              file_sha: '0123456789abcdef0123456789abcdef01234567',
              file_mtime: '1700000001',
              ext_info: { thumb_url: 'https://thumb.weiyun.com/f.png' },
            },
          ],
          finish_flag: true,
          total_dir_count: 1,
          hide_dir_count: 0,
          total_file_count: 1,
          hide_file_count: 0,
        }),
      };
    }
    return null;
  });
  try {
    const driver = newDriver();
    // probe 之后的稳态凭据：已带 wyctoken 与 csrfCheckedAt，不再探活
    const out = await driver.personalList({
      parent: 'DIRKEY',
      auth: { primary: `${COOKIE}; wyctoken=WYCTOKEN`, rootId: 'ROOTKEY', csrfCheckedAt: String(FIXED) },
    });
    // 第二页重复出现的 D1 被去重（weiyun.dart:429 if (!ids.add(id)) continue）
    assert.equal(out.files.length, 3);
    assert.deepEqual(out.files[0], {
      id: 'D1',
      name: '文件夹',
      displayName: null,
      isDirectory: true,
      parentId: 'DIRKEY',
      size: 0,
      modifiedAt: personalCloudDate('1700000000'),
      token: JSON.stringify({ ppdir_key: 'DIRKEY' }),
      thumbnailUrl: '',
      hashType: null,
      hashValue: null,
    });
    assert.equal(out.files[2].id, 'F1');
    assert.equal(out.files[2].size, 123);
    assert.equal(out.files[2].hashType, 'sha1');
    assert.equal(out.files[2].hashValue, '0123456789abcdef0123456789abcdef01234567');
    assert.equal(out.files[2].thumbnailUrl, 'https://thumb.weiyun.com/f.png');
    assert.match(out.files[2].modifiedAt, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
    const first = payloadOf(fake.urls('/DiskDirList')[0]);
    assert.deepEqual(first.body.ReqMsg_body['.weiyun.DiskDirListMsgReq_body'], {
      dir_key: 'DIRKEY',
      start: 0,
      count: 500,
      sort_field: 1,
      reverse_order: false,
      get_type: 0,
      get_abstract_url: false,
      get_dir_detail_info: false,
    });
    // 第二页 start = 第一页收集的条数（weiyun.dart:398 start: result.length）
    const second = payloadOf(fake.urls('/DiskDirList')[1]);
    assert.equal(second.body.ReqMsg_body['.weiyun.DiskDirListMsgReq_body'].start, 2);
    assert.equal(new URL(fake.urls('/DiskDirList')[0].url).searchParams.get('cmd'), '2208');
    assert.equal(listCalls, 2);
  } finally {
    fake.restore();
  }
});

test('个人盘列目录：无根目录信息时先取账号；隐藏条目计数不一致报错', async () => {
  const fake = installFake(baseRoutes((method, url) => {
    if (url.includes('/webapp/json/weiyunQdisk/DiskDirList')) {
      return {
        status: 200,
        body: envelope('DiskDirList', {
          dir_list: [{ dir_key: 'D1', dir_name: '文件夹', dir_mtime: '1700000000' }],
          file_list: [],
          finish_flag: true,
          total_dir_count: 1,
          hide_dir_count: 0,
          total_file_count: 5,
          hide_file_count: 0,
        }),
      };
    }
    return undefined;
  }));
  try {
    const driver = newDriver();
    // auth 未带 rootId：先 DiskUserInfoGet 拿根目录（wenxi openPersonal）
    const call0 = fake.urls('/DiskUserInfoGet');
    assert.equal(call0.length, 0);
    await assert.rejects(driver.personalList({ auth: { primary: COOKIE } }), /微云文件列表不完整/);
    assert.equal(fake.urls('/DiskUserInfoGet').length, 1);
    assert.equal(fake.urls('/DiskDirList')[0].url.includes('cmd=2208'), true);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：DiskFileBatchDownload + 下载专用 Cookie', async () => {
  const fake = installFake((method, url) => {
    if (url.includes('/webapp/json/weiyunQdiskClient/DiskFileBatchDownload')) {
      // weiyun.dart:472-518：file_list[0].retcode==0 + download_url + cookie_name/value
      return {
        status: 200,
        body: envelope('DiskFileBatchDownload', {
          file_list: [{ retcode: 0, download_url: 'https://dl.weiyun.com/f.mp4', cookie_name: 'dl_auth', cookie_value: 'V' }],
        }),
      };
    }
    return null;
  });
  try {
    const driver = newDriver();
    const file = { id: 'F1', parentId: 'DIRKEY', name: 'a.mp4', size: 123, hashType: 'sha1', hashValue: '0123456789abcdef0123456789abcdef01234567' };
    const out = await driver.personalFileUrl({
      file,
      auth: { primary: `${COOKIE}; wyctoken=WYCTOKEN`, rootId: 'ROOTKEY', csrfCheckedAt: String(FIXED) },
    });
    assert.equal(out.url, 'https://dl.weiyun.com/f.mp4');
    assert.equal(out.expectedSize, 123);
    assert.equal(out.checksumType, 'sha1');
    assert.equal(out.checksumValue, '0123456789abcdef0123456789abcdef01234567');
    assert.equal(out.guestDownload, false);
    assert.deepEqual(out.headers, {
      'User-Agent': DESKTOP_UA,
      Referer: `${WEB}/`,
      Cookie: 'dl_auth=V',
    });
    const call = fake.urls('/DiskFileBatchDownload')[0];
    const q = new URL(call.url).searchParams;
    assert.equal(q.get('cmd'), '2402');
    assert.deepEqual(payloadOf(call).body.ReqMsg_body['.weiyun.DiskFileBatchDownloadMsgReq_body'], {
      file_list: [{ pdir_key: 'DIRKEY', file_id: 'F1' }],
      download_type: 0,
    });
    await assert.rejects(
      driver.personalFileUrl({
        file: { id: 'F1', isDirectory: true, parentId: 'DIRKEY' },
        auth: { primary: `${COOKIE}; wyctoken=WYCTOKEN`, csrfCheckedAt: String(FIXED) },
      }),
      /微云文件信息不完整/,
    );
    await assert.rejects(driver.personalFileUrl({ file: { id: 'F1', parentId: 'DIRKEY' }, auth: null }), LoginRequired);
  } finally {
    fake.restore();
  }
});

test('个人盘取链：下载授权信息无效与无下载地址', async () => {
  const fake = installFake((method, url, options, index) => {
    if (url.includes('/DiskFileBatchDownload')) {
      if (index === 1) {
        return { status: 200, body: envelope('DiskFileBatchDownload', { file_list: [{ retcode: 0, download_url: 'https://dl.weiyun.com/f.mp4', cookie_name: 'bad name!', cookie_value: 'V' }] }) };
      }
      return { status: 200, body: envelope('DiskFileBatchDownload', { file_list: [{ retcode: 0, cookie_name: '', cookie_value: '' }] }) };
    }
    return null;
  });
  try {
    const driver = newDriver();
    const file = { id: 'F1', parentId: 'DIRKEY', name: 'a.mp4', size: 123 };
    const auth = { primary: `${COOKIE}; wyctoken=WYCTOKEN`, rootId: 'ROOTKEY', csrfCheckedAt: String(FIXED) };
    await assert.rejects(driver.personalFileUrl({ file, auth }), /微云下载授权信息无效/);
    await assert.rejects(driver.personalFileUrl({ file, auth }), /微云下载地址无效/);
  } finally {
    fake.restore();
  }
});

test('token 直填登录：Cookie 直接换账号', async () => {
  const fake = installFake(baseRoutes());
  try {
    const driver = newDriver();
    const step = await driver.loginStart({ mode: 'cookie', input: { raw: COOKIE }, data: {} });
    assert.equal(step.kind, 'done');
    // authenticate 过程探活吸收 wyctoken（weiyun.dart:355 authenticate → _session → _touch）
    assert.equal(step.credentials.primary, `${COOKIE}; wyctoken=WYCTOKEN`);
    assert.equal(step.account.name, '微云昵称');
    await assert.rejects(driver.loginStart({ mode: 'sms', input: {}, data: {} }), /微云不支持该登录方式/);
  } finally {
    fake.restore();
  }
});

test('捕获 JSON 信封rsp 字段为字符串时也能解出', async () => {
  const fake = installFake((method, url) => {
    if (url === `${WEB}/disk`) {
      return { status: 200, body: '<html></html>', headers: { 'set-cookie': ['wyctoken=WYCTOKEN; Path=/; Domain=.weiyun.com'] } };
    }
    if (url.includes('/DiskUserInfoGet')) {
      // weiyun.dart:279 object()：rsp_header/rsp_body 可能是 JSON 字符串
      return {
        status: 200,
        body: {
          data: JSON.stringify({
            rsp_header: JSON.stringify({ retcode: 0 }),
            rsp_body: JSON.stringify({ RspMsg_body: JSON.stringify({ '.weiyun.DiskUserInfoGetMsgRsp_body': JSON.stringify(USER_INFO) }) }),
          }),
        },
      };
    }
    return null;
  });
  try {
    const driver = newDriver();
    const out = await driver.probe({ auth: AUTH });
    assert.deepEqual(out.account, { name: '微云昵称', used: 100, total: 200 });
  } finally {
    fake.restore();
  }
});
