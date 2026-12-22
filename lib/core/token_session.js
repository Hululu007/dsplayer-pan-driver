'use strict';
// 对应 wenxi lib/data/providers/token_session.dart：token 型账号的会话（过期判定含 JWT exp、
// 刷新串行化、账号归属校验、refreshedFields 归一化）。无状态化：CredentialStore 的版本比对
// 替换为「会话对象内就地更新 credential，由驱动放回 authPatch」。

const { AppError, LoginRequired, requireThat } = require('./errors');
const { jStr, jInt, ifEmpty, tryInt } = require('./json');
const webTokens = require('./web_tokens');

class TokenSession {
  /**
   * @param {Record<string, string>} credential
   * @param {{managed?: boolean}} [options] candidate（登录候选）不做归属校验
   */
  constructor(credential, { managed = true } = {}) {
    this.credential = credential;
    this.managed = managed;
  }

  get access() {
    return String(this.credential.accessToken ?? '');
  }

  get refresh() {
    return String(this.credential.refreshToken ?? '');
  }

  /** @param {string} key */
  field(key) {
    return String(this.credential[key] ?? '');
  }
}

class TokenSessions {
  /**
   * @param {{key: string, shortName: string}} platform
   * @param {{now?: () => number}} [options]
   */
  constructor(platform, { now = Date.now } = {}) {
    this.platform = platform;
    this.now = now;
    /** @type {Map<string, Promise<void>>} 按账号串行化 token 轮换 */
    this.gates = new Map();
  }

  /** @param {Record<string, string>} credential @param {{candidate?: boolean}} [options] */
  open(credential, { candidate = false } = {}) {
    return new TokenSession({ ...credential }, { managed: !candidate });
  }

  /** @param {TokenSession} session */
  expired(session) {
    const expiry = tryInt(session.field('expiresAt')) ?? webTokens.jwtExpiry(session.access);
    return !session.access || (expiry > 0 && expiry <= this.now() + 60000);
  }

  /**
   * 需要时刷新（同账号并发只刷一次）。
   * @param {TokenSession} session
   * @param {(session: TokenSession) => Promise<void>} renew
   * @param {{force?: boolean, rejectedAccess?: string|null}} [options]
   */
  async fresh(session, renew, { force = false, rejectedAccess = null } = {}) {
    if (!force && !this.expired(session)) return;
    const key = `${this.platform.key}|${session.field('userId') || session.refresh}`;
    const previous = this.gates.get(key) ?? Promise.resolve();
    const run = previous.then(async () => {
      if (force && rejectedAccess != null && session.access !== rejectedAccess && session.access) return;
      if (!force && !this.expired(session)) return;
      if (!session.refresh) {
        throw new LoginRequired(`${this.platform.shortName}登录已过期，请重新网页登录`);
      }
      await renew(session);
    });
    this.gates.set(
      key,
      run.then(
        () => undefined,
        () => undefined,
      ),
    );
    return run;
  }

  /**
   * 把刷新回来的字段并入会话凭据（账号一致性校验）。
   * @param {TokenSession} session
   * @param {Record<string, string>} fieldsData
   */
  update(session, fieldsData) {
    const previous = session.credential;
    const userId = fieldsData.userId ?? '';
    requireThat(
      !userId || !previous.userId || userId === previous.userId,
      `${this.platform.shortName}返回的账号不一致，请重新登录`,
    );
    session.credential = { ...previous, ...fieldsData };
  }

  /**
   * 刷新接口响应 → 凭据字段（对应 refreshedFields）。
   * @param {TokenSession} session
   * @param {Record<string, any>} data
   * @returns {Record<string, string>}
   */
  refreshedFields(session, data) {
    const access = ifEmpty(jStr(data, 'access_token'), jStr(data, 'accessToken'));
    const refresh = ifEmpty(ifEmpty(jStr(data, 'refresh_token'), jStr(data, 'refreshToken')), session.refresh);
    requireThat(webTokens.validToken(access), `${this.platform.shortName}未返回有效登录凭据`);
    requireThat(!refresh || webTokens.validToken(refresh), `${this.platform.shortName}返回的续期凭据无效`);
    let expires = webTokens.epochMilliseconds(ifEmpty(jStr(data, 'expire_time'), jStr(data, 'expires_at')));
    const seconds = jInt(data, 'expires_in', jInt(data, 'expiresIn'));
    if (expires === 0 && seconds > 0) expires = this.now() + seconds * 1000;
    if (expires === 0) expires = webTokens.jwtExpiry(access);
    const out = {
      primary: webTokens.PRIMARY_IS_REFRESH.has(this.platform.key) ? refresh : access,
      accessToken: access,
      refreshToken: refresh,
      expiresAt: String(expires),
      userId: ifEmpty(jStr(data, 'user_id'), jStr(data, 'sub')),
      nickname: ifEmpty(jStr(data, 'nick_name'), jStr(data, 'nickname')),
    };
    for (const [from, to] of [
      ['default_drive_id', 'defaultDriveId'],
      ['resource_drive_id', 'resourceDriveId'],
      ['backup_drive_id', 'backupDriveId'],
    ]) {
      if (jStr(data, from)) out[to] = jStr(data, from);
    }
    return out;
  }
}

/** 直链等必须是不带用户信息的 http(s) 地址（对应 checkedCloudUrl）。 */
function checkedCloudUrl(value, message) {
  let uri = null;
  try {
    uri = new URL(value);
  } catch {
    uri = null;
  }
  requireThat(uri && ['https:', 'http:'].includes(uri.protocol) && uri.hostname && !uri.username && !uri.password && !/[\x00-\x20\x7f]/.test(value), message);
  return value;
}

/** @returns {[string|null, string|null]} [算法, 小写摘要] */
function cloudChecksum(type, value) {
  const algorithm = String(type).toLowerCase().replaceAll('-', '');
  const length = { md5: 32, sha1: 40, sha256: 64 }[algorithm];
  return length !== undefined && new RegExp(`^[a-fA-F0-9]{${length}}$`).test(String(value)) ? [algorithm, String(value).toLowerCase()] : [null, null];
}

function cloudFileName(name) {
  const trimmed = String(name).trim();
  requireThat(trimmed && !['.', '..'].includes(trimmed) && !/[/\\\x00-\x1f]/.test(name), '文件名不能包含路径分隔符或控制字符');
}

module.exports = { TokenSession, TokenSessions, checkedCloudUrl, cloudChecksum, cloudFileName, AppError };
