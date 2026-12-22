'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { QuarkDriver } = require('../lib/drivers/quark');
const { installFake, ok, quarkPlaybackRoutes } = require('./helpers');

const SHARE_URL = 'https://pan.quark.cn/s/abc123';

/** 免转存分享直链可用的脚本（对应 wenxi _shareDownload 命中的接口形态）。 */
function directRoutes() {
  return quarkPlaybackRoutes((m, url) => {
    if (url.includes('ve=6.9.7.761')) {
      return ok([{ fid: 'f1', download_url: 'https://dl.quark.cn/guest/a.mp4', size: 100 }]);
    }
    if (url.startsWith('https://dl.quark.cn/guest/')) {
      return { status: 206, body: 'x', headers: { 'content-range': ['bytes 0-0/100'], 'content-length': ['1'] } };
    }
    return undefined;
  });
}

test('下载路线（forPlayback=false）游客可用：免转存直链，不建临时目录', async () => {
  const fake = installFake(directRoutes());
  try {
    const driver = new QuarkDriver({ now: () => 1 });
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: null });
    const spec = await driver.shareFileUrl({ share, file: files[0], auth: null, forPlayback: false });
    assert.equal(spec.url, 'https://dl.quark.cn/guest/a.mp4');
    assert.equal(spec.guestDownload, true);
    assert.equal(spec.cleanupToken, null);
    assert.equal(fake.urls('/1/clouddrive/file?').length, 0, '游客直链不转存');
    const direct = fake.urls('ve=6.9.7.761')[0];
    assert.equal(direct.options.headers.Cookie, undefined, '游客请求不带 Cookie 头');
    assert.deepEqual(JSON.parse(direct.options.body), {
      fids: ['f1'],
      fids_token: ['TOK1'],
      pwd_id: 'abc123',
      stoken: 'STOKEN',
      speedup_session: '',
      token: '',
    });
  } finally {
    fake.restore();
  }
});

test('下载路线：直链不可用时回退转存（需登录）', async () => {
  const fake = installFake(
    quarkPlaybackRoutes((m, url) => (url.includes('ve=6.9.7.761') ? { status: 404, body: '' } : undefined)),
  );
  try {
    const driver = new QuarkDriver({ now: () => 1 });
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: null });
    // 直链接口 404（端点不可用）→ 直链不可用 → 回退转存 → 游客无账号 → 明示登录
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: null, forPlayback: false }), /请登录/);
  } finally {
    fake.restore();
  }
});

test('播放路线（forPlayback=true）必须登录，不尝试游客直链', async () => {
  const fake = installFake(directRoutes());
  try {
    const driver = new QuarkDriver({ now: () => 1 });
    const { share, files } = await driver.shareResolve({ url: SHARE_URL, auth: null });
    await assert.rejects(driver.shareFileUrl({ share, file: files[0], auth: null, forPlayback: true }), /分享下载需要登录账号/);
    assert.equal(fake.urls('ve=6.9.7.761').length, 0);
  } finally {
    fake.restore();
  }
});
