'use strict';
// 对应 wenxi lib/domain/web_tokens.dart：公共网页客户端存的是 token 对象而非 Cookie，
// 这里负责解析 / 校验 / 归一成凭据字段。

const { asJson } = require('./json');

const XUNLEI_WEB_CLIENT_ID = 'Xqp0kJBXWhwaTpB6';
const PIKPAK_WEB_CLIENT_ID = 'YUMx5nI8ZU8Ap8pm';
const TOKEN_PLATFORMS = new Set(['pikpak', 'feijipan', 'aliyun', 'guangya', 'xunlei', 'wopan', 'ilanzou']);
// 这两家的 primary 存 refresh token
const PRIMARY_IS_REFRESH = new Set(['aliyun', 'wopan']);

const supports = (platform) => TOKEN_PLATFORMS.has(platform);

const validToken = (value) =>
  typeof value === 'string' &&
  value.length >= 16 &&
  value.length <= 16384 &&
  /^[A-Za-z0-9._~+/=-]+$/.test(value) &&
  !['null', 'undefined'].includes(value);

const validILanzouToken = (value) =>
  typeof value === 'string' &&
  value.length >= 16 &&
  value.length <= 16384 &&
  /^[A-Za-z0-9._~+/=:!%&?\-]+$/.test(value);

/** 解析（可能是 JSON 字符串包裹的 JSON）并下钻 credentials/token/data 两层。 */
function decode(raw) {
  let value;
  try {
    value = JSON.parse(raw);
    if (typeof value === 'string' && value.trimStart().startsWith('{')) value = JSON.parse(value);
  } catch {
    return {};
  }
  let result = asJson(value);
  for (let depth = 0; depth < 2; depth++) {
    if ('access_token' in result || 'accessToken' in result || 'refresh_token' in result || 'refreshToken' in result) break;
    const nested = result.credentials ?? result.token ?? result.data;
    if (!nested || typeof nested !== 'object' || Array.isArray(nested)) break;
    result = asJson(nested);
  }
  return result;
}

/** @param {string} value 秒或毫秒时间戳 / ISO 时间 */
function epochMilliseconds(value) {
  const number = parseInt(String(value ?? ''), 10);
  if (!Number.isNaN(number) && number > 0) return number < 100000000000 ? number * 1000 : number;
  const t = Date.parse(String(value ?? ''));
  return Number.isNaN(t) ? 0 : t;
}

/** JWT 的 exp（毫秒），解析失败回 0。 */
function jwtExpiry(token) {
  try {
    const part = String(token).split('.')[1];
    const body = asJson(JSON.parse(Buffer.from(part, 'base64url').toString('utf8')));
    const exp = parseInt(String(body.exp ?? ''), 10);
    return Number.isNaN(exp) ? 0 : exp * 1000;
  } catch {
    return 0;
  }
}

function ilanzouFields(raw) {
  const value = String(raw ?? '').trim();
  const data = decode(value);
  const token = data.appToken || data.accessToken || (Object.keys(data).length ? '' : value);
  const uuid = String(data.uuid ?? '');
  if (!validILanzouToken(token) || (uuid && !/^[A-Za-z0-9_-]{8,128}$/.test(uuid))) return {};
  return { primary: token, accessToken: token, authType: 'webToken', ...(uuid ? { uuid } : {}) };
}

/**
 * 网页登录 / 粘贴的 token JSON → 凭据字段；无效返回空对象（对应 WebTokens.fields）。
 * @param {string} platform
 * @param {string} raw
 * @returns {Record<string, string>}
 */
function fields(platform, raw) {
  if (platform === 'feijipan') {
    const common = asJson(decode(raw).common);
    return ilanzouFields(Object.keys(common).length ? JSON.stringify(common) : raw);
  }
  if (platform === 'ilanzou') return ilanzouFields(raw);
  let value = String(raw ?? '').trim();
  // 只有原文以引号开头（JSON 字符串包裹）才尝试解码（对应 wenxi：裸 token 原样当凭据）
  if (value.startsWith('"')) {
    try {
      const unquoted = JSON.parse(value);
      if (typeof unquoted === 'string') value = unquoted.trim();
    } catch {
      return {};
    }
  }
  const data = decode(value);
  for (const key of ['access_token', 'accessToken', 'refresh_token', 'refreshToken']) {
    if (!(key in data)) continue;
    const token = data[key];
    if (typeof token !== 'string' || /[\x00-\x1f\x7f]/.test(token)) return {};
  }
  const pick = (keys) => {
    for (const key of keys) {
      const item = data[key];
      if (typeof item !== 'string' && typeof item !== 'number') continue;
      const text = String(item).trim();
      if (text && !/[\x00-\x1f\x7f]/.test(text)) return text;
    }
    return '';
  };

  let access = pick(['access_token', 'accessToken']);
  let refresh = pick(['refresh_token', 'refreshToken']);
  if (Object.keys(data).length === 0) {
    value = value.replace(/^Bearer\s+/i, '');
    if (PRIMARY_IS_REFRESH.has(platform)) refresh = value;
    else access = value;
  }
  if (
    (access && !validToken(access)) ||
    (refresh && !validToken(refresh)) ||
    (platform === 'aliyun' && !refresh) ||
    (!access && !refresh)
  ) {
    return {};
  }

  const expires = epochMilliseconds(pick(['expires_at', 'expire_time', 'expiresAt', 'expireTime']));
  const out = {
    primary: PRIMARY_IS_REFRESH.has(platform) ? refresh : access,
    accessToken: access,
    refreshToken: refresh,
    authType: 'webToken',
    userId: pick(['user_id', 'userId', 'sub']),
    nickname: pick(['nick_name', 'nickname', 'name', 'user_name']),
  };
  if (['guangya', 'xunlei', 'pikpak'].includes(platform)) out.deviceId = pick(['device_id', 'deviceId']);
  if (platform === 'xunlei') {
    out.clientId = XUNLEI_WEB_CLIENT_ID;
    if (validToken(pick(['captcha_token', 'captchaToken']))) out.captchaToken = pick(['captcha_token', 'captchaToken']);
  }
  if (platform === 'pikpak') {
    if (pick(['client_id', 'clientId']) === PIKPAK_WEB_CLIENT_ID) out.clientId = PIKPAK_WEB_CLIENT_ID;
    if (validToken(pick(['captcha_token', 'captchaToken']))) out.captchaToken = pick(['captcha_token', 'captchaToken']);
  }
  if (platform === 'guangya' && validToken(pick(['device_sign', 'deviceSign']))) out.deviceSign = pick(['device_sign', 'deviceSign']);
  if (expires > 0) out.expiresAt = String(expires);
  out.defaultDriveId = pick(['default_drive_id', 'defaultDriveId']);
  out.resourceDriveId = pick(['resource_drive_id', 'resourceDriveId']);
  out.backupDriveId = pick(['backup_drive_id', 'backupDriveId']);
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== ''));
}

/** 粘贴的凭据是否可用（对应 LoginCredentials.plausible 里 WebTokens.supports 分支）。 */
const plausible = (platform, raw) => Object.keys(fields(platform, raw)).length > 0;

module.exports = {
  supports,
  fields,
  decode,
  plausible,
  validToken,
  validILanzouToken,
  epochMilliseconds,
  jwtExpiry,
  XUNLEI_WEB_CLIENT_ID,
  PIKPAK_WEB_CLIENT_ID,
  PRIMARY_IS_REFRESH,
};
