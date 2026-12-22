'use strict';
// 测试辅助：替换 core/http 的 request 为脚本化的假传输层，并记录每次调用。
// 响应样本形态照各家真实接口录制（见 fixtures.js），不触网。

const http = require('../lib/core/http');
const { AppError } = require('../lib/core/errors');

/**
 * @typedef {{status?: number, body?: any, headers?: Record<string, string[]>}} FakeResponse
 */

/**
 * @param {(method: string, url: string, options: any, index: number) => FakeResponse|null} routes 命中返回响应，未命中返回 null（视为网络失败）
 */
function installFake(routes) {
  const originals = {
    request: http.request,
    get: http.get,
    postJson: http.postJson,
    postForm: http.postForm,
    peek: http.peek,
  };
  /** @type {{method: string, url: string, options: any}[]} */
  const calls = [];
  /** @param {string} method @param {string} url @param {any} options 统一成含 headers/body 的完整选项 */
  const send = async (method, url, options = {}) => {
    // 模拟真实传输层的语义：空字符串值的头不发送（dio 只发 isNotEmpty 的头）
    const headers = {};
    for (const [k, v] of Object.entries(options.headers ?? {})) {
      if (v !== '') headers[k] = v;
    }
    const normalized = { ...options, headers };
    const call = { method, url: String(url), options: normalized };
    calls.push(call);
    const route = routes(method, String(url), normalized, calls.length);
    if (!route) {
      throw new AppError(`网络请求失败：测试未命中路由 ${method} ${url}`, { code: 'network' });
    }
    return new http.HttpResult(
      route.status ?? 200,
      typeof route.body === 'string' ? route.body : JSON.stringify(route.body ?? {}),
      route.headers ?? {},
    );
  };
  http.request = (method, url, options = {}) => send(method, url, { ...options, headers: options.headers ?? {} });
  http.get = (url, headers = {}, options = {}) => send('GET', url, { ...options, headers });
  http.postJson = (url, body, headers = {}, options = {}) =>
    send('POST', url, { ...options, headers, body: JSON.stringify(body), contentType: 'application/json; charset=utf-8' });
  http.postForm = (url, body, headers = {}, options = {}) =>
    send('POST', url, { ...options, headers, body, contentType: 'application/x-www-form-urlencoded; charset=utf-8' });
  http.peek = (url, headers = {}, { maxBytes = 8192, followRedirects = true, timeout = 30000 } = {}) =>
    send('GET', url, {
      headers: { ...headers, Range: `bytes=0-${maxBytes - 1}` },
      followRedirects,
      maxBytes,
      prefixOnly: true,
      timeout,
    });
  return {
    calls,
    /** @param {string} fragment */
    urls: (fragment) => calls.filter((c) => c.url.includes(fragment)),
    restore: () => Object.assign(http, originals),
  };
}

const ok = (data, extra = {}) => ({ status: 200, body: { status: 200, code: 0, message: 'ok', data }, ...extra });
const json = (status, body, headers) => ({ status, body, headers });

const COOKIE = '__pus=P; __puus=U';
const SHARE_URL = 'https://pan.quark.cn/s/abc123';

/**
 * 夸克分享转存 + 快传播放取链的完整脚本。
 * @param {(method: string, url: string, options: any, index: number) => FakeResponse|undefined} [override] 先于默认路由
 */
function quarkPlaybackRoutes(override) {
  return (method, url, options, index) => {
    const hit = override ? override(method, url, options, index) : undefined;
    if (hit !== undefined) return hit;
    if (url.includes('/1/clouddrive/member')) return ok({ nickname: '测试用户', use_capacity: '123', total_capacity: '1024' });
    if (url.includes('/share/sharepage/token')) return ok({ title: '分享标题', first_fid: 'rootfid', stoken: 'STOKEN' });
    if (url.includes('/share/sharepage/detail')) {
      return ok({ list: [{ fid: 'f1', file_name: 'a.mp4', dir: false, size: 100, share_fid_token: 'TOK1', updated_at: '2024' }] });
    }
    if (url.includes('/1/clouddrive/file/sort')) {
      return ok({ list: [{ fid: 'rootdir', file_name: 'DsPlayer临时转存', dir: true, size: 0 }] });
    }
    if (url.endsWith('/1/clouddrive/file?pr=ucpro&fr=pc')) return ok({ fid: 'trdir', finish: true });
    if (url.includes('/share/sharepage/save')) return ok({ task_id: 'task1' });
    if (url.includes('/1/clouddrive/task?')) return ok({ status: 2, task_status: 2, save_as: { save_as_top_fids: ['newfid'] } });
    if (url.includes('/chat/conv/msg/batch_send')) {
      // 快传针对的是转存后的新文件（newfid），不是分享里的原 fid
      return ok({ send_msg_list: [{ store_msg_id: 'm1', conversation_id: '3000008641494773', conversation_type: 3, fid: 'newfid' }] });
    }
    if (url.includes('/chat/conv/file/acquire_dl_token')) return ok({ token: 'DLTOKEN' });
    if (url.includes('/1/clouddrive/file/download')) {
      return ok([{ fid: 'newfid', file_name: 'a.mp4', download_url: 'https://dl.quark.cn/play/a.mp4', size: 100 }]);
    }
    return null;
  };
}

module.exports = { installFake, ok, json, COOKIE, SHARE_URL, quarkPlaybackRoutes };
