'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { LoginCookieJar } = require('../lib/core/cookie_jar');
const { cookiePairs, mergeCookies } = require('../lib/core/credentials');
const { query, form, tryInt, jInt, ifEmpty } = require('../lib/core/json');
const links = require('../lib/core/links');
const http = require('../lib/core/http');
const { unescapeDisplayName } = require('../lib/core/html');
const probe = require('../lib/core/probe');
const { ReadRetryScope, guarded } = require('../lib/core/retry');
const { CleanupRegistry } = require('../lib/core/cleanup');
const { installFake, ok } = require('./helpers');

test('LoginCookieJar：域白名单、过期、路径匹配与排序', () => {
  let now = 1_000_000;
  const jar = new LoginCookieJar(['quark.cn', 'pan.quark.cn'], () => new Date(now));
  const response = (cookies) => ({ setCookies: () => cookies });
  jar.absorb(new URL('https://pan.quark.cn/a/b'), response(['__pus=1; Domain=.quark.cn; Path=/', 'x=2; Path=/a', 'bad=3; Domain=evil.com']));
  assert.equal(jar.header(new URL('https://drive-pc.quark.cn/z')), '__pus=1');
  assert.deepEqual(jar.header(new URL('https://pan.quark.cn/a/b/c')).split('; '), ['x=2', '__pus=1']);
  jar.absorb(new URL('https://pan.quark.cn/'), response(['e=9; Max-Age=1']));
  now += 2000;
  assert.equal(jar.header(new URL('https://pan.quark.cn/')).includes('e=9'), false);
  jar.clear();
  assert.equal(jar.header(new URL('https://pan.quark.cn/')), '');
});

test('cookiePairs / mergeCookies：首个出现的键优先', () => {
  assert.deepEqual(cookiePairs('Cookie: a=1; b=2; =x; c'), { a: '1', b: '2' });
  assert.equal(mergeCookies(['a=1; b=2', 'a=9; c=3']), 'a=1; b=2; c=3');
});

test('query / form / tryInt 对齐 Dart 语义', () => {
  assert.equal(query('https://x/y', { a: 1, b: 'x y', c: [1, 2] }), 'https://x/y?a=1&b=x+y&c=1&c=2');
  // Dart Uri.encodeQueryComponent 保留 -_.!~*'()，只把空格变 '+'
  assert.equal(query('https://x/y?z=1', { a: '~!' }), 'https://x/y?z=1&a=~!');
  assert.equal(form({ k: null }), 'k=');
  assert.equal(tryInt('12'), 12);
  assert.equal(tryInt('x'), null);
  assert.equal(tryInt(3.9), 3);
});

test('整数解析严格对应 int.tryParse：带尾巴/空白不是数字', () => {
  // wenxi JsonRead.integer 走 int.tryParse；'12abc' 在 Dart 解析失败取 fallback，
  // 旧实现 parseInt 会得到 12
  assert.equal(tryInt('12abc'), null);
  assert.equal(tryInt(' 12'), null);
  assert.equal(jInt({ a: '12abc' }, 'a'), 0);
  assert.equal(jInt({ a: '12abc' }, 'a', -5), -5);
  assert.equal(jInt({ a: ' 7' }, 'a', 9), 9);
  assert.equal(tryInt('-7'), -7);
  assert.equal(tryInt('+7'), 7);
  assert.equal(tryInt('0x10'), null);
  assert.equal(jInt({ a: 12.9 }, 'a'), 12);
  assert.equal(tryInt('1700000000000abc'), null);
});

test('ifEmpty：null / undefined / 空串都取 fallback', () => {
  assert.equal(ifEmpty(undefined, 'fb'), 'fb');
  assert.equal(ifEmpty(null, 'fb'), 'fb');
  assert.equal(ifEmpty('', 'fb'), 'fb');
  assert.equal(ifEmpty('x', 'fb'), 'x');
});

test('request：地址校验对应 DioJsonHttp（http/https、无 userInfo）', async () => {
  await assert.rejects(http.request('GET', 'ftp://example.com/x'), /请求地址无效/);
  await assert.rejects(http.request('GET', 'https://user:pass@pan.quark.cn/x'), /请求地址无效/);
  await assert.rejects(http.request('GET', 'not a url at all'), /请求地址无效/);
});

test('request：空字符串值的头不发送（对应 dio 的 isNotEmpty 过滤）', async () => {
  const fake = installFake(() => ok({}));
  try {
    await http.get('https://drive-pc.quark.cn/1/clouddrive/member', { Cookie: '', 'User-Agent': 'UA' });
    const headers = fake.calls[0].options.headers;
    assert.equal(headers.Cookie, undefined);
    assert.equal(headers['User-Agent'], 'UA');
  } finally {
    fake.restore();
  }
});

test('ReadRetryScope：预算 clamp 到 64（对应 clamp(0, maxDownloadRetries)）', () => {
  assert.equal(new ReadRetryScope({ retries: 100 }).retries, 64);
  assert.equal(new ReadRetryScope({ retries: -3 }).retries, 0);
});

test('links：提取码、路径 ID、hash 路由', () => {
  assert.equal(links.passcodeFromUrl('https://pan.quark.cn/s/abc?pwd=4f3k'), '4f3k');
  assert.equal(links.passcodeFromText('链接 … 提取码: ab12'), 'ab12');
  assert.equal(links.pathId('https://pan.quark.cn/s/abc123?x=1', '/s/([A-Za-z0-9]+)'), 'abc123');
  assert.equal(links.pathId('https://www.alipan.com/drive#/s/xyz', '/s/([A-Za-z0-9]+)'), 'xyz');
  assert.equal(links.queryId('https://pan.baidu.com/s/1AbC?surl=AbC', 'surl'), 'AbC');
  assert.equal(links.queryId('https://x/?sk=a_b-1', 'sk'), 'a_b-1');
});

test('unescapeDisplayName：数字与常见命名实体，未知保留', () => {
  assert.equal(unescapeDisplayName('a&amp;b &#20013;&#x6587; &nosuch; &lt;i&gt;'), 'a&b 中文 &nosuch; <i>');
  assert.equal(unescapeDisplayName('&#0; &#xD800;'), '&#0; &#xD800;');
});

test('probe：状态映射（限频 / 登录 / 提取码 / 失效 / 不确定）', () => {
  assert.throws(() => probe.failure('429', ''), /频繁/);
  assert.throws(() => probe.failure('0', 'Too Many Requests'), /频繁/);
  assert.equal(probe.failure('0', '需要登录'), 'uncertain');
  assert.equal(probe.failure('41008', '', { locked: new Set(['41008']) }), 'locked');
  assert.equal(probe.failure('41008', ''), 'uncertain');
  assert.equal(probe.failure('0', '分享文件已被删除'), 'bad');
  assert.equal(probe.failure('0', '其他'), 'uncertain');
  assert.equal(probe.error({ code: 0, _probe_http_status: 200 }), null);
  assert.equal(probe.error({ code: 0, _probe_http_status: 404 }), 'uncertain');
  assert.equal(probe.files([]), 'bad');
  assert.equal(probe.files([{ fid: 'a' }]), 'ok');
  assert.equal(probe.files([{ x: 1 }]), 'uncertain');
});

test('withBudget：探针异常一律归为不确定', async () => {
  assert.equal(await probe.withBudget(async () => { throw new Error('boom'); }), 'uncertain');
  assert.equal(await probe.withBudget(async () => 'ok'), 'ok');
});

test('ReadRetryScope：瞬时状态重试后成功，预算用尽抛错', async () => {
  let n = 0;
  const scope = new ReadRetryScope({ retries: 3 });
  const call = () => scope.execute(async () => ({ status: ++n < 3 ? 503 : 200, header: () => '' }));
  assert.equal((await call()).status, 200);
  const small = new ReadRetryScope({ retries: 0 });
  await assert.rejects(small.execute(async () => ({ status: 429, header: () => '' })), /频繁/);
  assert.equal(await guarded(async () => 'plain'), 'plain');
});

test('CleanupRegistry：登记、执行、卸载', async () => {
  const fake = installFake(() => ok({}));
  try {
    const reg = new CleanupRegistry(null);
    const token = reg.stage({ url: 'https://drive-pc.quark.cn/1/clouddrive/file/delete', body: '{"filelist":["d"]}', headers: {} });
    assert.equal(await reg.runToken(token), true);
    assert.equal(await reg.runToken(token), false);
    assert.equal(fake.urls('/file/delete').length, 1);
  } finally {
    fake.restore();
  }
});
