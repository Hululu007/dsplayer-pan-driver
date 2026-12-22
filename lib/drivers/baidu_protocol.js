'use strict';
// 百度网盘协议层。逐段移植自 wenxi（z7786/wenxi，commit 97d6a05）：
//   lib/data/providers/baidu.dart            BaiduConnector（check/openShare/list/transfer/download）
//   lib/data/providers/baidu_app_client.dart BaiduAppClient（安装身份 / 机型环境 / SAPI 参数）
//   lib/data/providers/baidu_local_preview.dart  SAPI 身份 → 激活上报 → RC4 解 uinfo → locatedownload
//   lib/data/providers/baidu_playback.dart   BaiduPlaybackClient（App/DLNA 视频直链）
//   lib/data/providers/baidu_resolved_link.dart / baidu_download_resolver.dart
//   lib/domain/links.dart                    baidu 分享 ID（surl query 或 /s/1xxx 路径）
// 无状态化：CredentialStore → 壳带 auth / 回 authPatch；安装身份 deviceId 存凭据字段
// installationDevice（wenxi 存 vault secret baidu.installation_device）。
// 有意不移植：公益解析路线（BaiduShareRoute.publicParser / BaiduPublicParser，依赖 wenxi
// 自选解析站与每日口令）、上传、建分享、重命名/移动/删除管理、transferMd5、
// refreshTransfer（依赖壳持久化的 DownloadSpec.source，本服务每次取链重新转存）。
// 百度不走 UA 池（wenxi BaiduConnector 用裸 http）。

const { AppError, LoginRequired, requireThat } = require('../core/errors');
const { jStr, jInt, jObj, jBool, objects, tryInt, form, query, newId } = require('../core/json');
const http = require('../core/http');
const { cookiePairs } = require('../core/credentials');
const crypto = require('../core/crypto');

const WEB = 'https://pan.baidu.com';
// baidu.dart:107-110
const DEFAULT_APP_ID = '250528';
const WEB_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const APP_VERSION = '13.15.4';
// 临时转存根目录（wenxi 为「/文析助手临时转存」，此处按本服务改名，行为一致）
const TEMP_ROOT = '/DsPlayer临时转存';
const TEMP_DIR_RE = /^\/DsPlayer临时转存\/tr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VIDEO_EXTS = new Set(['mp4', 'mkv', 'avi', 'mov', 'flv', 'ts', 'm3u8', 'm4v', 'webm', 'wmv']);
const isVideo = (name) => VIDEO_EXTS.has(String(name).split('.').pop().toLowerCase());

/** Dart Uri.encodeQueryComponent（与 core/json.js 内部实现同款，UA 机型字段用）。 */
function encodeQueryComponent(value) {
  return encodeURIComponent(String(value))
    .replace(/[!'()~]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)
    .replace(/%20/g, '+');
}

/** wenxi _allowedUrl（baidu_local_preview.dart:314-327）。 */
function allowedUrl(value) {
  let uri = null;
  try {
    uri = new URL(value);
  } catch {
    return false;
  }
  const host = uri.hostname.toLowerCase();
  return (
    ['https:', 'http:'].includes(uri.protocol) &&
    !uri.username &&
    !uri.password &&
    !uri.hash &&
    !/[\x00-\x20\x7f\\]/.test(value) &&
    ['baidu.com', 'baidupcs.com', 'baidubce.com'].some((d) => host === d || host.endsWith(`.${d}`))
  );
}

/**wenxi LinkParser.shareId 的 baidu 分支（links.dart:559-561）。 */
function shareIdOf(url) {
  let uri = null;
  try {
    uri = new URL(String(url ?? ''));
  } catch {
    return null;
  }
  if (!['http:', 'https:'].includes(uri.protocol) || uri.username || uri.password) return null;
  const host = uri.hostname.toLowerCase();
  if (!['pan.baidu.com', 'baidu.com'].some((d) => host === d || host.endsWith(`.${d}`))) return null;
  const links = require('../core/links');
  return links.queryId(url, 'surl') ?? links.pathId(url, '/s/[A-Za-z0-9_-]([A-Za-z0-9_-]+)');
}

/** wenxi BaiduAppClient：安装身份与机型环境（baidu_app_client.dart）。 */
class BaiduAppClient {
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    /** 实例级兜底安装身份（wenxi 生成后存 vault secret，这里由 authPatch 带回壳持久化）。 */
    this.deviceId = `${newId().replaceAll('-', '').toUpperCase()}|0`;
    /** 平台通道环境（wenxi Windows 上回落 {}；Node 由登录 input.device 提供）。 */
    this.environment = {};
  }

  /** 登录时从壳设备环境注入（baidu_app_client.dart 的 clientEnvironment 通道）。 */
  setDeviceEnvironment(device) {
    const env = device && typeof device === 'object' ? device : {};
    this.environment = {
      ...(typeof env.model === 'string' && env.model ? { model: env.model } : {}),
      ...(typeof env.osVersion === 'string' && env.osVersion ? { osVersion: env.osVersion } : {}),
      ...(typeof env.os === 'string' && env.os && !env.osVersion ? { osVersion: env.os } : {}),
      ...(typeof env.networkType === 'string' && env.networkType ? { networkType: env.networkType } : {}),
      ...(Number.isFinite(env.networkSubtype) ? { networkSubtype: Math.trunc(env.networkSubtype) } : {}),
    };
  }

  get model() {
    return (jStr(this.environment, 'model').trim() || 'AsterLink');
  }

  get release() {
    return (jStr(this.environment, 'osVersion').trim() || '13');
  }

  /**baidu_app_client.dart:36-38（机型/系统两段走 Java URLEncoder 口径）。 */
  agent(agentVersion = APP_VERSION) {
    return `netdisk;${agentVersion};${encodeQueryComponent(this.model)};android-android;${encodeQueryComponent(this.release)};JSbridge4.4.0;jointBridge;1.1.0;`;
  }

  get downloadUserAgent() {
    return this.agent(APP_VERSION);
  }

  get channel() {
    return `android_${this.release}_${this.model}_bd-netdisk_1`;
  }

  serviceDevice(deviceId) {
    return {
      downloadVersion: APP_VERSION,
      id: deviceId,
      model: this.model,
      osVersion: this.release,
      networkType: jStr(this.environment, 'networkType'),
      networkSubtype: Math.min(Math.max(jInt(this.environment, 'networkSubtype'), 0), 100),
    };
  }

  parameters(deviceId) {
    const network = jStr(this.environment, 'networkType').toLowerCase();
    const validNetwork = /^[a-z0-9._-]{1,64}$/.test(network);
    const subtype = Math.min(Math.max(jInt(this.environment, 'networkSubtype'), 0), 100);
    const apn = { wifi: 1, '3gnet': 21, '3gwap': 22, cmnet: 31, uninet: 32, ctnet: 33, cmwap: 41, uniwap: 42, ctwap: 43 }[network] ?? 0;
    return {
      devuid: deviceId,
      cuid: deviceId,
      ...(validNetwork ? { network_type: network } : {}),
      apn_id: validNetwork ? `${apn}_${subtype}` : '0_0',
      freeisp: 0,
      // App 默认 2（免流查询未配置）；0 会被 locatedownload 以 errno 31023 拒绝
      queryfree: 2,
    };
  }
}

/** wenxi _PreviewRequest：账号预览/下载取链（baidu_local_preview.dart）。 */
class BaiduLocalPreview {
  /** @param {{cookie, path, fileId, appId, device}} options */
  constructor({ cookie, path, fileId, appId, device }) {
    this.cookie = cookie;
    this.path = path;
    this.fileId = fileId;
    this.appId = appId || DEFAULT_APP_ID;
    this.device = { ...device };
  }

  static VERSION = APP_VERSION;
  static SAPI_KEY = '0c2d71b9d3aee3947c59a7480df05e85';

  get bduss() {
    return cookiePairs(this.cookie).BDUSS ?? '';
  }

  get id() {
    return jStr(this.device, 'id');
  }

  get model() {
    return ifEmptyStr(jStr(this.device, 'model'), 'AsterLink');
  }

  get release() {
    return ifEmptyStr(jStr(this.device, 'osVersion'), '13');
  }

  get downloadVersion() {
    return ifEmptyStr(jStr(this.device, 'downloadVersion'), APP_VERSION);
  }

  get channel() {
    return `android_${this.release}_${this.model}_bd-netdisk_1`;
  }

  agent(version = APP_VERSION) {
    return `netdisk;${version};${encodeQueryComponent(this.model)};android-android;${encodeQueryComponent(this.release)};JSbridge4.4.0;jointBridge;1.1.0;`;
  }

  get parameters() {
    const network = jStr(this.device, 'networkType').toLowerCase();
    const valid = /^[a-z0-9._-]{1,64}$/.test(network);
    const apns = { wifi: 1, '3gnet': 21, '3gwap': 22, cmnet: 31, uninet: 32, ctnet: 33, cmwap: 41, uniwap: 42, ctwap: 43 };
    return {
      devuid: this.id,
      cuid: this.id,
      freeisp: 0,
      queryfree: 2,
      apn_id: valid ? `${apns[network] ?? 0}_${Math.min(Math.max(jInt(this.device, 'networkSubtype'), 0), 100)}` : '0_0',
      ...(valid ? { network_type: network } : {}),
    };
  }

  get base() {
    return {
      ...this.parameters,
      app_id: this.appId,
      clienttype: 1,
      version: APP_VERSION,
      channel: '',
      bdstoken: crypto.md5(this.bduss),
    };
  }

  /**wenxi sortedForm（baidu_local_preview.dart:85-90）。 */
  static sortedForm(data) {
    return form(Object.fromEntries(Object.keys(data).sort().map((k) => [k, data[k]]))).replaceAll('%7E', '~');
  }

  /**wenxi request（baidu_local_preview.dart:92-145）。 */
  async request(endpoint, { query: qs = {}, body, userAgent, allowMissingCode = false } = {}) {
    const response = await http.request(body == null ? 'GET' : 'POST', Object.keys(qs).length ? `${endpoint}?${BaiduLocalPreview.sortedForm(qs)}` : endpoint, {
      body: body == null ? undefined : BaiduLocalPreview.sortedForm(body),
      headers: { Cookie: this.cookie, 'User-Agent': userAgent ?? this.agent() },
      contentType: body == null ? undefined : 'application/x-www-form-urlencoded; charset=utf-8',
      followRedirects: false,
    });
    if (response.status === 401) throw new LoginRequired('百度登录已失效，请重新网页登录');
    if (!response.successful) {
      const retryable = [408, 429, 500, 502, 503, 504].includes(response.status);
      throw new AppError('百度本地取链暂不可用，请稍后重试', { code: retryable ? 'transient' : 'app', retryable });
    }
    requireThat(response.body.length <= 2 * 1024 * 1024, '百度本地取链响应过大');
    const data = response.json;
    const rawCode = data.errno !== undefined ? data.errno : data.error_code;
    requireThat(rawCode !== undefined && rawCode !== null || allowMissingCode, '百度本地取链响应缺少状态');
    if (rawCode !== undefined && rawCode !== null) {
      requireThat(
        (typeof rawCode === 'number' && Number.isInteger(rawCode)) || (typeof rawCode === 'string' && /^-?\d+$/.test(rawCode)),
        '百度本地取链响应状态无效',
      );
      const code = parseInt(String(rawCode), 10);
      if (code === -6) throw new LoginRequired('百度登录已失效，请重新网页登录');
      if (code !== 0) throw new AppError('百度本地取链失败，请稍后重试', { code: 'transient', retryable: true });
    }
    return data;
  }

  /**wenxi resolve（baidu_local_preview.dart:147-225）。 */
  async resolve() {
    requireThat(this.cookie.length <= 32768 && !/[\x00-\x1f\x7f]/.test(this.cookie), '百度登录信息无效');
    if (!this.bduss) throw new LoginRequired('请先登录百度网盘');
    requireThat(
      /^[a-fA-F0-9]{32}\|0$/.test(this.id) &&
        this.model.length <= 128 &&
        this.release.length <= 32 &&
        !/[\x00-\x1f\x7f]/.test(`${this.model}${this.release}`) &&
        [APP_VERSION, '12.1.3'].includes(this.downloadVersion),
      '百度客户端参数无效',
    );
    const numericId = /^\d{1,32}$/.test(this.fileId);
    requireThat(
      /^\d{1,32}$/.test(this.appId) && (this.path.startsWith('/') || numericId) && this.path.length <= 8192 && !/[\x00-\x1f\x7f]/.test(this.path),
      '百度文件标识无效',
    );
    if (this.path.startsWith('/')) {
      let vip = '';
      try {
        const member = await this.request(`${WEB}/rest/2.0/xpan/nas`, { query: { ...this.base, method: 'uinfo' } });
        if (['0', '1', '2'].includes(jStr(member, 'vip_type'))) vip = jStr(member, 'vip_type');
      } catch (e) {
        if (e instanceof LoginRequired) throw e;
      }
      try {
        return { url: await this.locate(await this.preview(vip)), preview: true };
      } catch (e) {
        if (e instanceof LoginRequired) throw e;
      }
      try {
        return { url: await this.locate(vip ? { vip } : {}) };
      } catch (e) {
        if (e instanceof LoginRequired) throw e;
        if (!numericId) throw e;
      }
    }
    const data = await this.request(`${WEB}/api/filemetas`, {
      query: { ...this.base, dlink: 1, fsids: JSON.stringify([this.fileId]) },
      userAgent: this.agent(this.downloadVersion),
    });
    const entries = objects(data.info);
    const matching = entries.find((e) => jStr(e, 'fs_id') === this.fileId);
    const entry = matching ?? (entries.length === 1 && !jStr(entries[0], 'fs_id') ? entries[0] : null);
    const url = entry ? jStr(entry, 'dlink') : '';
    requireThat(allowedUrl(url), '百度没有返回可用下载链接');
    return { url };
  }

  /**wenxi preview（baidu_local_preview.dart:227-282）：SAPI 身份 + 激活上报 + RC4 解 uinfo。 */
  async preview(vip) {
    const identityForm = {
      bduss: this.bduss,
      client: 'android',
      tpl: 'netdisk',
      appid: 1,
      app_version: APP_VERSION,
      sdk_version: '9.0.0.0.3',
      sdkversion: '9.0.0.0.3',
      clientid: this.id,
      cuid: this.id,
    };
    identityForm.sig = crypto.md5(`${BaiduLocalPreview.sortedForm(identityForm)}&sign_key=${BaiduLocalPreview.SAPI_KEY}`);
    const identity = await this.request('https://passport.baidu.com/v2/sapi/center/getuinfo', {
      body: identityForm,
      userAgent: 'tpl:netdisk;android_sapi_v9.0.0.0.3',
    });
    const uid = ifEmptyStr(jStr(identity, 'uid'), jStr(identity, 'userid'));
    requireThat(/^\d{1,32}$/.test(uid), '百度预览会话暂不可用');
    const activation = await this.request(`${WEB}/api/report/user`, {
      query: {
        ...this.base,
        channel: this.channel,
        action: 'ANDROID_ACTIVE_FRONTDESK',
        timestamp: Date.now(),
        ...(vip ? { vip } : {}),
      },
    });
    const encoded = jStr(activation, 'uinfo');
    requireThat(encoded && encoded.length <= 4096, '百度预览会话暂不可用');
    const bytes = crypto.rc4(uid, Buffer.from(encoded, 'base64'));
    try {
      const secret = bytes.toString('utf8');
      requireThat(secret, '百度预览会话暂不可用');
      const stamp = String(Math.floor(Date.now() / 1000));
      const hash = crypto.sha1(this.bduss);
      return {
        ...this.parameters,
        channel: this.channel,
        time: stamp,
        rand: crypto.sha1(`${hash}${uid}${secret}${stamp}${this.id}`),
        use: 1,
        ...(vip ? { vip } : {}),
      };
    } finally {
      bytes.fill(0);
    }
  }

  /**wenxi locate（baidu_local_preview.dart:284-311）。 */
  async locate(extra) {
    const data = await this.request('https://d.pcs.baidu.com/rest/2.0/pcs/file', {
      query: {
        ...this.base,
        method: 'locatedownload',
        ver: '2.0',
        check_blue: 1,
        esl: 1,
        dtype: 0,
        ehps: 1,
        path: this.path,
        ...extra,
      },
      userAgent: this.agent(this.downloadVersion),
      allowMissingCode: true,
    });
    let fallback = null;
    for (const item of objects(data.urls)) {
      if ('encrypt' in item && jStr(item, 'encrypt') !== '0') continue;
      const url = jStr(item, 'url');
      if (!allowedUrl(url)) continue;
      if (url.startsWith('https:')) return url;
      fallback ??= url;
    }
    requireThat(fallback !== null, '百度没有返回可用下载链接');
    return fallback;
  }
}

function ifEmptyStr(value, fallback) {
  return String(value ?? '').length ? value : fallback;
}

/** wenxi BaiduPlaybackClient（baidu_playback.dart）：App/DLNA 视频直链。 */
class BaiduPlaybackClient {
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
  }

  static APP_USER_AGENT = 'netdisk;13.35.7;24031PN0DC;android-android;12;JSbridge4.4.0;jointBridge;1.1.0;';
  static MEDIA_USER_AGENT = 'com.android.chrome/131.0.6778.200 (Linux;Android 10) AndroidXMedia3/1.5.1';
  static WEB_USER_AGENT =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
  static DLNA_USER_AGENT = 'netdisk;P2SP;2.2.91.136;android-android;';
  static DLNA_DEVICE = '73CED981D0F186D12BC18CAE1684FFD5|VSRCQTF6W';
  static DLNA_VERSION = '11.30.2';

  /**wenxi personal（baidu_playback.dart:36-111）。 */
  async personal(file, cookie) {
    const path = ifEmptyStr(jStr(file, 'token'), jStr(file, 'id').startsWith('/') ? jStr(file, 'id') : '');
    requireThat(path.startsWith('/'), '百度视频缺少文件路径，请刷新文件列表');
    let failure = null;
    for (const alternate of [false, true]) {
      const parameters = alternate
        ? {
            type: 'VideoURL',
            path,
            fs_id: jStr(file, 'id'),
            devuid: '0%1',
            clienttype: 1,
            channel: 'android_15_25010PN30C_bd-netdisk_1523a',
            nom3u8: 1,
            dlink: 1,
            media: 1,
            origin: 'dlna',
          }
        : {
            type: 'M3U8_FLV_264_480',
            path,
            origin: 'dlna',
            check_blue: 1,
            app_id: 250528,
            devuid: `${newId().replaceAll('-', '').toUpperCase()}|${newId().replaceAll('-', '').substring(0, 9).toUpperCase()}`,
            clienttype: 80,
            channel: 'android_12_V2238A_bd-netdisk_1024266g',
            network_type: 'wifi',
            version: '12.11.9',
          };
      try {
        const response = await http.request('GET', query(`${WEB}/api/mediainfo`, parameters), {
          headers: {
            Cookie: cookie,
            'User-Agent': alternate ? BaiduPlaybackClient.WEB_USER_AGENT : BaiduPlaybackClient.APP_USER_AGENT,
            Referer: `${WEB}/disk/main`,
            Accept: 'application/json, text/plain, */*',
          },
          followRedirects: false,
        });
        const data = this.data(response);
        return await this.media(this.dlink(data, jStr(file, 'id')), file, {
          'User-Agent': alternate ? 'netdisk' : BaiduPlaybackClient.MEDIA_USER_AGENT,
          'Accept-Encoding': 'identity',
        });
      } catch (e) {
        if (e instanceof LoginRequired || (e instanceof AppError && !e.retryable && e.name !== 'BaiduVideoLinkUnavailable')) throw e;
        failure = e;
      }
    }
    throw failure ?? new AppError('百度视频播放接口暂不可用，请稍后重试');
  }

  /**wenxi share（baidu_playback.dart:113-202）。 */
  async share(session, file, { cookie, sekey }) {
    const bduss = cookiePairs(cookie).BDUSS ?? '';
    if (!bduss) throw new LoginRequired('百度视频播放需要登录账号');
    const metadata = jObj(session, 'metadata');
    requireThat(
      [jStr(metadata, 'shareId'), jStr(metadata, 'uk'), jStr(file, 'id')].every((value) => /^[1-9]\d*$/.test(String(value))),
      '百度分享视频信息不完整，请重新解析分享',
    );
    const user = this.data(
      await http.request('GET', query('https://mbd.baidu.com/userx/v1/info/get', {
        appname: 'baiduboxapp',
        fields: JSON.stringify(['uid']),
        client: '',
        clientfrom: '',
        lang: 'zh-cn',
        tpl: '',
        ttt: '',
      }), {
        headers: {
          Cookie: cookie,
          'User-Agent': BaiduPlaybackClient.WEB_USER_AGENT,
          Accept: 'application/json, text/plain, */*',
        },
        followRedirects: false,
      }),
    );
    const uid = jStr(jObj(jObj(user, 'data'), 'fields'), 'uid');
    requireThat(/^[1-9]\d*$/.test(uid), '百度未返回账号 UID，请重新网页登录');
    const time = String(this.now());
    const sha = (value) => crypto.sha1(value);
    const rand = sha(
      `${sha(bduss)}${uid}ebrcUYiuxaZv2XGu7KIYKxUrqfnOfpDF${time}${BaiduPlaybackClient.DLNA_DEVICE}${BaiduPlaybackClient.DLNA_VERSION}ae5821440fab5e1a61a025f014bd8972`,
    );
    const response = await http.request('GET', query(`${WEB}/share/list`, {
      shareid: jStr(metadata, 'shareId'),
      uk: jStr(metadata, 'uk'),
      fid: jStr(file, 'id'),
      sekey,
      origin: 'dlna',
      devuid: BaiduPlaybackClient.DLNA_DEVICE,
      clienttype: 1,
      channel: 'android_12_zhao_bd-netdisk_1024266h',
      version: BaiduPlaybackClient.DLNA_VERSION,
      time,
      rand,
    }), {
      headers: {
        Cookie: cookie,
        'User-Agent': BaiduPlaybackClient.DLNA_USER_AGENT,
        Referer: `${WEB}/`,
        Accept: 'application/json, text/plain, */*',
      },
      followRedirects: false,
    });
    const data = this.data(response);
    requireThat(jInt(data, 'errno', jInt(data, 'error_code')) === 0, '百度分享视频取链失败，请重新解析分享或稍后重试');
    return this.media(this.dlink(data, jStr(file, 'id')), file, {
      'User-Agent': BaiduPlaybackClient.DLNA_USER_AGENT,
      Referer: `${WEB}/`,
      'Accept-Encoding': 'identity',
    });
  }

  /**wenxi _data。 */
  data(response) {
    if (response.status === 401) throw new LoginRequired('百度登录已失效，请重新网页登录');
    requireThat(response.body.length <= 512 * 1024, '百度视频接口响应过大');
    let data;
    try {
      data = response.json;
    } catch {
      throw new BaiduVideoLinkUnavailable(`百度视频接口响应异常（HTTP ${response.status}）`);
    }
    const code = jInt(data, 'errno', jInt(data, 'error_code'));
    if (code === -6) throw new LoginRequired('百度登录已失效，请重新网页登录');
    if ([-9, 31066].includes(code)) throw new AppError('百度视频文件或分享已失效，请刷新列表');
    if (!response.successful && response.status !== 400) {
      throw new BaiduVideoLinkUnavailable(`百度视频接口暂不可用（HTTP ${response.status}）`);
    }
    return data;
  }

  /**wenxi _dlink。 */
  dlink(data, fileId) {
    const entries = [
      ...(data.info && typeof data.info === 'object' && !Array.isArray(data.info) ? [data.info] : []),
      ...objects(data.info),
      ...objects(data.list),
      ...(typeof data.dlink === 'string' ? [data] : []),
    ];
    const idOf = (item) => ifEmptyStr(jStr(item, 'fs_id'), jStr(item, 'fid'));
    const identified = entries.filter((entry) => idOf(entry));
    if (identified.length) {
      requireThat(identified.some((entry) => idOf(entry) === fileId), '百度返回的视频标识不一致，请刷新列表');
    }
    const candidates = identified.length ? identified.filter((entry) => idOf(entry) === fileId) : entries;
    for (const entry of candidates) {
      const url = jStr(entry, 'dlink').trim();
      if (url) return this.validUrl(url).toString();
    }
    throw new BaiduVideoLinkUnavailable('百度没有返回视频播放链接，请稍后重试');
  }

  /**wenxi _url。 */
  validUrl(value) {
    let uri = null;
    try {
      uri = new URL(value);
    } catch {
      uri = null;
    }
    const host = uri?.hostname.toLowerCase() ?? '';
    requireThat(
      uri &&
        ['https:', 'http:'].includes(uri.protocol) &&
        !uri.username &&
        !/[\x00-\x1f\x7f]/.test(value) &&
        ['baidu.com', 'baidupcs.com', 'baidubce.com'].some((domain) => host === domain || host.endsWith(`.${domain}`)),
      '百度返回的视频地址无效',
    );
    return uri;
  }

  /**wenxi _media（baidu_playback.dart:272-366）：手工跟跳转 + 有界探测。 */
  async media(address, file, headers) {
    let uri = this.validUrl(address);
    for (let redirects = 0; redirects <= 5; redirects++) {
      const pre = await http.peek(uri.toString(), headers, { maxBytes: 1024, followRedirects: false });
      if ([301, 302, 303, 307, 308].includes(pre.status)) {
        const location = pre.header('location');
        requireThat(location && redirects < 5, '百度视频地址跳转失败');
        const next = this.validUrl(new URL(location, uri).toString());
        requireThat(uri.protocol !== 'https:' || next.protocol === 'https:', '百度视频地址跳转无效');
        uri = next;
        continue;
      }
      if (![200, 206].includes(pre.status) || !pre.body) {
        throw new BaiduVideoLinkUnavailable(`百度视频地址暂不可用（HTTP ${pre.status}）`);
      }
      const encoding = pre.header('content-encoding').trim().toLowerCase();
      if (encoding && encoding !== 'identity') {
        throw new BaiduVideoLinkUnavailable('百度视频地址未返回原始字节，请稍后重试');
      }
      const type = pre.header('content-type').toLowerCase();
      const text = pre.body.replace(/^\s+/, '');
      if (
        type.includes('text/html') ||
        type.includes('json') ||
        /^(?:<!doctype\s+html|<html\b|\{)/i.test(text)
      ) {
        throw new BaiduVideoLinkUnavailable('百度视频地址返回了错误页面，请稍后重试');
      }
      const playlist = type.includes('mpegurl') || text.startsWith('#EXTM3U');
      let size = 0;
      if (!playlist) {
        if (pre.status === 206) {
          const range = /^bytes 0-(\d+)\/(\d+)$/i.exec(pre.header('content-range'));
          requireThat(range, '百度视频分段响应无效');
          size = parseInt(range[2], 10);
          requireThat(size > 0 && parseInt(range[1], 10) === Math.min(Math.max(size - 1, 0), 1023), '百度视频分段响应无效');
        } else {
          size = parseInt(pre.header('content-length'), 10) || 0;
        }
        requireThat(jInt(file, 'size') <= 0 || size <= 0 || size === jInt(file, 'size'), '百度视频大小已变化，请刷新文件列表');
      }
      return {
        url: address,
        fileName: jStr(file, 'name'),
        headers,
        expectedSize: playlist ? 0 : size > 0 ? size : jInt(file, 'size'),
        checksumType: playlist ? null : (jStr(file, 'hashType') || null),
        checksumValue: playlist ? null : (jStr(file, 'hashValue') || null),
      };
    }
    throw new AppError('百度视频地址跳转过多');
  }
}

class BaiduVideoLinkUnavailable extends AppError {
  constructor(message) {
    super(message);
    this.name = 'BaiduVideoLinkUnavailable';
  }
}

class BaiduFileMissing extends AppError {
  constructor() {
    super('百度文件或分享已失效');
    this.name = 'BaiduFileMissing';
  }
}

class BaiduProtocol {
  /** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} [deps] */
  constructor(deps = {}) {
    this.now = deps.now ?? Date.now;
    this.stageCleanup = deps.stageCleanup ?? (() => undefined);
    this.runCleanupDeps = deps.runCleanup ?? (async () => undefined);
    this.client = new BaiduAppClient(deps);
    this.playbackClient = new BaiduPlaybackClient(deps);
    this.taskDelayMs = 750;
  }

  /** 安装身份：凭据里绑定的优先（wenxi vault secret baidu.installation_device）。 */
  deviceIdOf(credential) {
    const saved = String(credential?.installationDevice ?? '');
    return /^[A-Fa-f0-9]{32}\|0$/.test(saved) ? saved : this.client.deviceId;
  }

  // ───────── 通用判据 ─────────

  /**wenxi check（baidu.dart:163-214）。 */
  checked(result, { allowExisting = false, allowMissingCode = false, missingShareKey = false } = {}) {
    if (result.status === 401) throw new LoginRequired('百度登录已失效，请重新网页登录');
    const j = result.json;
    const rawCode = 'errno' in j ? j.errno : j.error_code;
    // int.tryParse 口径：只有整数字面量才可解析
    const text = rawCode === undefined || rawCode === null ? '' : String(rawCode);
    const parsed = /^[+-]?\d+$/.test(text) ? parseInt(text, 10) : null;
    const errno = parsed === null ? (rawCode == null && allowMissingCode && result.successful ? 0 : -1) : parsed;
    if (errno === -6) throw new LoginRequired('百度登录已失效，请重新网页登录');
    if (result.successful && [-9, 31066].includes(errno)) throw new BaiduFileMissing();
    if (errno === 8888) throw new AppError('百度文件接口返回异常（8888），请稍后重试或重新网页登录');
    if (missingShareKey && [2, -12].includes(errno)) throw new AppError('该百度分享需要提取码，请补充后重新解析');
    const message = ifEmptyStr(
      ifEmptyStr(ifEmptyStr(ifEmptyStr(jStr(j, 'err_msg'), jStr(j, 'show_msg')), jStr(j, 'errmsg')), jStr(j, 'error_msg')),
      '',
    );
    requireThat(
      result.successful && (errno === 0 || (allowExisting && [-8, 12].includes(errno))),
      message ||
        ({ [-12]: '百度提取码错误，请重新输入', [-9]: '百度文件或分享已失效', 31066: '百度文件或分享已失效', 403: '百度分享已失效或无权访问' }[errno] ??
          `百度请求失败（errno=${errno}）`),
    );
    for (const item of objects(j.info)) {
      if ('errno' in item) {
        requireThat(jInt(item, 'errno', -1) === 0, ifEmptyStr(jStr(item, 'errmsg'), '百度部分文件操作失败，请刷新列表后重试'));
      }
    }
    return j;
  }

  /**wenxi cookie()（baidu.dart:148-153）。 */
  cookieOf(credential) {
    const value = String(credential?.primary ?? '').trim().replace(/^Cookie:/i, '').trim();
    if (!plausibleCookie(value)) throw new LoginRequired('百度登录信息不完整，请重新网页登录');
    return value;
  }

  /**wenxi appId()（baidu.dart:138-146）。 */
  appIdOf(credential) {
    const id = ifEmptyStr(ifEmptyStr(jStr(credential, 'appId'), jStr(credential, 'secondary')), DEFAULT_APP_ID).trim();
    requireThat(/^\d+$/.test(id), '百度应用 ID 格式无效，可清空后使用默认值');
    return id;
  }

  webHeaders(cookie) {
    return { Cookie: cookie, 'User-Agent': WEB_UA };
  }

  diskHeaders(cookie) {
    return { Cookie: cookie, 'User-Agent': this.client.agent() };
  }

  /**wenxi _appToken：Android API 的 CSRF 是 MD5(BDUSS)。 */
  appToken(cookie) {
    const bduss = cookiePairs(cookie).BDUSS ?? '';
    return bduss ? crypto.md5(bduss) : '';
  }

  /**wenxi _appParams（baidu.dart:119-136）。 */
  appParams(cookie, id = DEFAULT_APP_ID, deviceId = this.client.deviceId) {
    const token = this.appToken(cookie);
    return {
      app_id: id,
      clienttype: 1,
      version: APP_VERSION,
      // channel 保留为空：Android 渠道包会拒绝浏览器会话（errno 2）
      channel: '',
      ...(token ? { bdstoken: token } : {}),
      ...this.client.parameters(deviceId),
    };
  }

  // ───────── 账号 ─────────

  /**wenxi account()（baidu.dart:216-247）。 */
  async account(credential) {
    const id = this.appIdOf(credential);
    const ck = this.cookieOf(credential);
    const deviceId = this.deviceIdOf(credential);
    const quota = this.checked(
      await http.get(query(`${WEB}/api/quota`, { ...this.appParams(ck, id, deviceId), checkrecycle: 1 }), this.diskHeaders(ck)),
    );
    const used = tryInt(quota.used);
    const total = tryInt(quota.total);
    requireThat(used !== null && used >= 0 && total !== null && total > 0, '百度未返回有效容量，请重试');
    let nickname = ifEmptyStr(jStr(credential, 'nickname'), '百度用户');
    try {
      const profile = await this.profile(credential, deviceId);
      nickname = ifEmptyStr(ifEmptyStr(jStr(profile, 'netdisk_name'), jStr(profile, 'baidu_name')), nickname);
    } catch (e) {
      if (e instanceof LoginRequired) throw e;
      // 容量已证明会话可用；展示名接口不可用不作数
    }
    return { name: nickname, used, total };
  }

  /**wenxi _profile：xpan/nas uinfo。 */
  async profile(credential, deviceId = this.deviceIdOf(credential)) {
    const ck = this.cookieOf(credential);
    return this.checked(
      await http.get(query(`${WEB}/rest/2.0/xpan/nas`, { ...this.appParams(ck, this.appIdOf(credential), deviceId), method: 'uinfo' }), this.diskHeaders(ck)),
    );
  }

  /**wenxi authenticate（baidu.dart:249-264）。 */
  async authenticate(credential) {
    const share = await this.openPersonal(credential);
    // 配额不证明会话能读文件：先过一次真实列目录（只取首页）
    await this.compatibleList(share, share.rootId, credential, { firstPageOnly: true });
    let profile;
    try {
      profile = await this.account(credential);
    } catch {
      profile = { name: ifEmptyStr(jStr(credential, 'nickname'), '百度用户') };
    }
    return { credentials: credential, account: profile };
  }

  // ───────── 分享 ─────────

  /**wenxi _shareKey（baidu.dart:351-362）。 */
  shareKey(value) {
    let key = String(value ?? '');
    try {
      key = decodeURIComponent(key);
    } catch {
      throw new AppError('百度分享凭证无效，请重新解析');
    }
    requireThat(!/[\x00-\x1f\x7f]/.test(key), '百度分享凭证无效，请重新解析');
    return key;
  }

  /**wenxi _shareCookie（baidu.dart:364-371）。 */
  shareCookie(cookie, sekey) {
    const pairs = cookiePairs(cookie);
    for (const key of Object.keys(pairs)) {
      if (key.toLowerCase() === 'bdclnd') delete pairs[key];
    }
    if (sekey) pairs.BDCLND = encodeURIComponent(this.shareKey(sekey));
    return Object.entries(pairs)
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  /**wenxi _shareList（baidu.dart:373-396）。 */
  async shareList(id, sekey, directory, cookie, page) {
    return this.checked(
      await http.get(query(`${WEB}/rest/2.0/xpan/share`, {
        method: 'list',
        shorturl: id,
        page,
        num: 100,
        root: !directory || directory === '/' ? 1 : 0,
        dir: directory || '/',
        ...(sekey ? { sekey: this.shareKey(sekey) } : {}),
      }), {
        ...this.webHeaders(this.shareCookie(cookie, sekey)),
        Referer: `${WEB}/s/1${id}`,
      }),
      { missingShareKey: !sekey },
    );
  }

  /**wenxi openShare（baidu.dart:289-334，账号路线）。 */
  async openShare(link, credential) {
    const id = link.shareId;
    requireThat(id, '百度分享链接缺少短链接 ID');
    const ck = credential?.primary ?? '';
    let sekey = '';
    if (link.passcode) {
      sekey = jStr(
        this.checked(
          await http.postForm(query(`${WEB}/share/verify`, { surl: id }), form({ pwd: link.passcode, vcode_str: '', vcode: '' }), {
            ...this.webHeaders(ck),
            Referer: `${WEB}/s/1${id}`,
          }),
        ),
        'randsk',
      );
      requireThat(sekey, '百度没有返回分享凭证');
    }
    const result = await this.shareList(id, sekey, '/', ck, 1);
    return {
      mode: 'share',
      title: ifEmptyStr(jStr(result, 'title'), '百度分享'),
      rootId: '/',
      metadata: { baiduShareRoute: 'account', shortId: id, sekey, shareId: jStr(result, 'share_id'), uk: jStr(result, 'uk'), cookie: ck },
      sourceLink: link,
    };
  }

  /**wenxi openPersonal（baidu.dart:339-349）。 */
  async openPersonal(credential) {
    const ck = this.cookieOf(credential);
    return { mode: 'personal', title: '我的百度网盘', rootId: '/', metadata: { cookie: ck } };
  }

  /**wenxi list → _compatibleList / _list（baidu.dart:397-527）。 */
  async list(browse, parent, credential, { firstPageOnly = false } = {}) {
    try {
      return await this.rawList(browse, parent, credential);
    } catch (e) {
      if (!(e instanceof LoginRequired) || browse.mode !== 'personal' || credential == null) throw e;
      // App 会话被拒（errno 2 / -6 之外的会话问题）：同账号回退 Web 分页从第 1 页重列
      this.cookieOf(credential);
      return this.rawList(browse, parent, credential, { web: true, firstPageOnly });
    }
  }

  async compatibleList(browse, parent, credential, { firstPageOnly = false } = {}) {
    return this.list(browse, parent, credential, { firstPageOnly });
  }

  async rawList(browse, parent, credential, { web = false, firstPageOnly = false } = {}) {
    const share = browse.mode === 'share';
    if (!share && credential == null) throw new LoginRequired('请先登录百度网盘');
    const ck = share ? ifEmptyStr(credential?.primary ?? '', jStr(browse.metadata, 'cookie')) : this.cookieOf(credential);
    const files = [];
    const seen = new Set();
    for (let page = 1; page <= 100; page++) {
      const j = share
        ? await this.shareList(jStr(browse.metadata, 'shortId'), jStr(browse.metadata, 'sekey'), parent, ck, page)
        : this.checked(
            await http.get(query(`${WEB}/api/list`, {
              ...(web
                ? { channel: 'chunlei', clienttype: 0, app_id: this.appIdOf(credential), web: 1, page, num: 100 }
                : { ...this.appParams(ck, this.appIdOf(credential), this.deviceIdOf(credential)), start: (page - 1) * 100, limit: 100, preset: 0 }),
              order: 'time',
              desc: 1,
              dir: parent || '/',
            }), web
              ? { ...this.webHeaders(ck), Referer: `${WEB}/disk/main` }
              : this.diskHeaders(ck)),
          );
      requireThat(Array.isArray(j.list), '百度文件列表响应不完整，请刷新重试');
      const batch = objects(j.list);
      let fresh = 0;
      for (const item of batch) {
        const directory = jInt(item, 'isdir') === 1 || jBool(item, 'isdir');
        const path = jStr(item, 'path');
        const id = ifEmptyStr(jStr(item, 'fs_id'), directory ? path : '');
        requireThat(id && (!directory || path.startsWith('/')), '百度文件信息不完整，请刷新列表');
        if (seen.has(id)) continue;
        seen.add(id);
        fresh++;
        const thumbs = jObj(item, 'thumbs');
        files.push({
          id,
          name: jStr(item, 'server_filename'),
          displayName: null,
          size: jInt(item, 'size'),
          isDirectory: directory,
          parentId: parent,
          // 分享与个人目录都保留 fs_id，遍历用路径 token
          token: path,
          modifiedAt: jStr(item, 'server_mtime'),
          thumbnailUrl: ifEmptyStr(ifEmptyStr(jStr(thumbs, 'url3'), jStr(thumbs, 'url2')), jStr(thumbs, 'url1')),
          hashType: null,
          hashValue: null,
        });
      }
      if (firstPageOnly || batch.length < 100 || fresh === 0) break;
      requireThat(page < 100, '目录文件过多，请缩小范围后重试');
    }
    return files;
  }

  // ───────── 转存与取链 ─────────

  /**wenxi _ownsShare（baidu.dart:276-287）。 */
  async ownsShare(browse, credential) {
    const owner = jStr(browse.metadata, 'uk');
    if (!owner) return false;
    try {
      return jStr(await this.profile(credential), 'uk') === owner;
    } catch (e) {
      if (e instanceof LoginRequired) throw e;
      return false;
    }
  }

  /**wenxi _mkdir（baidu.dart:848-872）。 */
  async mkdir(path, credential, { allowExisting = false } = {}) {
    const ck = this.cookieOf(credential);
    return this.checked(
      await http.postForm(query(`${WEB}/api/create`, { ...this.appParams(ck, this.appIdOf(credential), this.deviceIdOf(credential)), a: 'commit', norename: '' }), form({
        path,
        isdir: 1,
        size: 0,
        block_list: '[]',
        local_ctime: Math.floor(Date.now() / 1000),
        local_mtime: Math.floor(Date.now() / 1000),
      }), this.diskHeaders(ck)),
      { allowExisting },
    );
  }

  /**wenxi _managerUrl（baidu.dart:874-881）。 */
  managerUrl(op, cookie, id, deviceId = this.client.deviceId) {
    return query(`${WEB}/api/filemanager`, {
      ...this.appParams(cookie, id, deviceId),
      async: 0,
      onnest: 'fail',
      opera: op,
      ...(op === 'delete' ? { newVerify: 1 } : {}),
    });
  }

  /**wenxi _manage（baidu.dart:882-890）。 */
  async manage(op, files, credential) {
    const ck = this.cookieOf(credential);
    return this.checked(
      await http.postForm(this.managerUrl(op, ck, this.appIdOf(credential), this.deviceIdOf(credential)), form({ filelist: JSON.stringify(files) }), this.diskHeaders(ck)),
    );
  }

  /**wenxi _transfer（baidu.dart:1158-1197）。 */
  async transfer(browse, file, target, credential) {
    const ck = this.cookieOf(credential);
    const sekey = jStr(browse.metadata, 'sekey');
    requireThat(/^\d+$/.test(jStr(file, 'id')), '百度文件标识缺失，请重新打开分享列表');
    let shareId = jStr(browse.metadata, 'shareId');
    let uk = jStr(browse.metadata, 'uk');
    if (!shareId || !uk) {
      const root = await this.shareList(jStr(browse.metadata, 'shortId'), sekey, '/', ck, 1);
      shareId = jStr(root, 'share_id');
      uk = jStr(root, 'uk');
    }
    requireThat(shareId && uk, '百度分享信息不完整，请重新解析链接');
    const j = this.checked(
      await http.postForm(query(`${WEB}/share/transfer`, {
        ...this.appParams(ck, this.appIdOf(credential), this.deviceIdOf(credential)),
        shareid: shareId,
        from: uk,
        ...(sekey ? { sekey: this.shareKey(sekey) } : {}),
        ondup: 'newcopy',
      }), form({ fsidlist: JSON.stringify([jStr(file, 'id')]), path: target, force: 1 }), {
        ...this.diskHeaders(this.shareCookie(ck, sekey)),
        Origin: WEB,
        Referer: `${WEB}/s/`,
      }),
    );
    const items = objects(jObj(j, 'extra').list);
    const item = items[0];
    requireThat(item && jStr(item, 'to_fs_id'), '百度转存未返回文件信息');
    return item;
  }

  /**wenxi _insideTransfer。 */
  insideTransfer(path, directory) {
    if (!String(path).startsWith(`${directory}/`)) return false;
    const name = String(path).substring(directory.length + 1);
    return !!name && !['..', '.'].includes(name) && !name.includes('/');
  }

  /**wenxi _confirmedTransfer（baidu.dart:727-760）：转存回执先于列表可见，重试可见性。 */
  async confirmedTransfer(directory, fileId, path, size, credential) {
    const personal = await this.openPersonal(credential);
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt > 0) {
        await new Promise((resolve) => setTimeout(resolve, attempt * 400));
      }
      let files;
      try {
        files = await this.list(personal, directory, credential);
      } catch (e) {
        if (e instanceof BaiduFileMissing) files = [];
        else throw e;
      }
      const saved = files.find((f) => f.id === fileId);
      if (saved) {
        requireThat(
          !saved.isDirectory && saved.token === path && (size <= 0 || saved.size === size),
          '百度转存文件信息发生变化，请重新解析',
        );
        return saved;
      }
    }
    return null;
  }

  /**wenxi _downloadUrl（baidu.dart:823-846）：设备内置接口取链。 */
  async downloadUrl(file, credential) {
    const ck = this.cookieOf(credential);
    const id = this.appIdOf(credential);
    const path = ifEmptyStr(jStr(file, 'token'), jStr(file, 'id').startsWith('/') ? jStr(file, 'id') : '');
    const result = await new BaiduLocalPreview({
      cookie: ck,
      path,
      fileId: jStr(file, 'id'),
      appId: id,
      device: this.client.serviceDevice(this.deviceIdOf(credential)),
    }).resolve();
    return result;
  }

  /**wenxi download（baidu.dart:614-717）。 */
  async download(browse, file, credential) {
    requireThat(!file.isDirectory, '文件夹不能直接下载');
    if (isVideo(file.name)) return this.playback(browse, file, credential);
    if (credential == null) throw new LoginRequired('百度下载需要登录账号');
    const ck = this.cookieOf(credential);
    const id = this.appIdOf(credential);
    let cleanupToken = null;
    let direct;
    if (browse.mode === 'share' && !(await this.ownsShare(browse, credential))) {
      const directory = `${TEMP_ROOT}/tr_${newId()}`;
      await this.mkdir(TEMP_ROOT, credential, { allowExisting: true });
      await this.mkdir(directory, credential);
      const cleanup = { drive: 'baidu', args: { directory, credential: { ...credential } } };
      // 先登记清理，再转存（wenxi DownloadCleanup 语义）
      cleanupToken = this.stageCleanup(cleanup) ?? null;
      try {
        const transferred = await this.transfer(browse, file, directory, credential);
        const path = jStr(transferred, 'to');
        requireThat(this.insideTransfer(path, directory), '百度转存未返回完整文件路径');
        const saved = await this.confirmedTransfer(directory, jStr(transferred, 'to_fs_id'), path, jInt(file, 'size'), credential);
        requireThat(saved, '百度转存文件尚未就绪，请稍后重试');
        direct = await this.downloadUrl(saved, credential);
      } catch (e) {
        try {
          await this.runCleanup(cleanup.args);
        } catch {
          /* 已登记的清理会在后续安全时机重试 */
        }
        throw e;
      }
    } else {
      direct = await this.downloadUrl(file, credential);
    }
    requireThat(direct.url, '百度没有返回可用下载链接');
    return {
      url: direct.url,
      fileName: jStr(file, 'name'),
      expectedSize: jInt(file, 'size'),
      checksumType: file.hashType ?? null,
      checksumValue: file.hashValue ?? null,
      headers: {
        Cookie: ck,
        'User-Agent': this.client.downloadUserAgent,
        Referer: `${WEB}/`,
        'Accept-Encoding': 'identity',
        'Content-Transfer-Encoding': 'binary',
      },
      expiresAt: null,
      cleanupToken,
    };
  }

  /**wenxi playback（baidu.dart:529-612）。 */
  async playback(browse, file, credential) {
    requireThat(!file.isDirectory && jStr(file, 'id'), '请选择要播放的文件');
    if (!isVideo(jStr(file, 'name'))) return this.download(browse, file, credential);
    if (credential == null) throw new LoginRequired('百度视频播放需要登录账号');
    const ck = this.cookieOf(credential);
    if (browse.mode === 'share') {
      let current = browse;
      const reopened = !jStr(browse.metadata, 'shareId') || !jStr(browse.metadata, 'uk');
      if (reopened) {
        requireThat(browse.sourceLink, '百度分享信息不完整，请重新解析');
        current = await this.openShare(browse.sourceLink, credential);
      }
      let sekey = jStr(current.metadata, 'sekey');
      const link = current.sourceLink;
      if (!reopened && link?.passcode) {
        const shortId = ifEmptyStr(jStr(current.metadata, 'shortId'), jStr(link, 'shareId'));
        requireThat(/^[A-Za-z0-9_-]+$/.test(shortId), '百度分享信息不完整，请重新解析');
        const verified = jStr(
          this.checked(
            await http.postForm(query(`${WEB}/share/verify`, { surl: shortId }), form({ pwd: link.passcode, vcode_str: '', vcode: '' }), {
              ...this.webHeaders(ck),
              Referer: `${WEB}/s/1${shortId}`,
            }),
          ),
          'randsk',
        );
        requireThat(verified, '百度没有返回分享凭证，请重新解析');
        sekey = verified;
      }
      return this.playbackClient.share(current, file, {
        cookie: this.shareCookie(ck, sekey),
        sekey: sekey ? this.shareKey(sekey) : '',
      });
    }
    let current = file;
    if (!String(jStr(file, 'token')).startsWith('/') && !String(jStr(file, 'id')).startsWith('/')) {
      const personal = await this.openPersonal(credential);
      const files = await this.list(personal, jStr(file, 'parentId') || '/', credential);
      const resolved = files.find((f) => f.id === jStr(file, 'id') && !f.isDirectory);
      requireThat(resolved, '百度视频文件已失效，请刷新文件列表');
      current = resolved;
    }
    return this.playbackClient.personal(current, ck);
  }

  /** 临时目录清理（契约 §六 B 形态）：只删本服务创建的唯一目录。 */
  async runCleanup(args) {
    const { directory, credential } = args ?? {};
    requireThat(TEMP_DIR_RE.test(String(directory ?? '')), '临时目录标识无效');
    await this.manage('delete', [directory], credential);
  }
}

/**wenxi LoginCredentials.plausible 的 baidu 分支：Cookie 含非空 BDUSS。 */
function plausibleCookie(raw) {
  const value = String(raw ?? '');
  if (!value.trim() || /[\x00-\x1f\x7f-\x9f]/.test(value)) return false;
  return 'BDUSS' in cookiePairs(value);
}

module.exports = {
  BaiduProtocol,
  BaiduAppClient,
  BaiduLocalPreview,
  BaiduPlaybackClient,
  BaiduVideoLinkUnavailable,
  BaiduFileMissing,
  plausibleCookie,
  shareIdOf,
  allowedUrl,
  WEB,
  WEB_UA,
  DEFAULT_APP_ID,
  APP_VERSION,
  isVideo,
};
