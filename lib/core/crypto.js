'use strict';
// 对应 wenxi lib/core/crypto_box.dart（aesCbc）、lib/core/login_crypto.dart（LoginRsa /
// encryptTianyi）及各家散落的自实现算法（RC4 / CRC32 / secp256k1 可恢复签名）。
// 除 secp256k1（@noble/secp256k1，node:crypto 无可恢复签名）外全部走 node:crypto。

const nodeCrypto = require('node:crypto');
const { requireThat } = require('./errors');

const random = (length) => nodeCrypto.randomBytes(length);

/** AES-CBC + PKCS7（对应 CryptoBox.aesCbc）。 */
function aesCbc(encrypt, data, key, iv) {
  const k = Buffer.isBuffer(key) ? key : Buffer.from(key);
  const i = Buffer.isBuffer(iv) ? iv : Buffer.from(iv);
  const d = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const cipher = encrypt ? nodeCrypto.createCipheriv(`aes-${k.length * 8}-cbc`, k, i) : nodeCrypto.createDecipheriv(`aes-${k.length * 8}-cbc`, k, i);
  return Buffer.concat([cipher.update(d), cipher.final()]);
}

/** AES-ECB + PKCS7（蓝奏优享 / 小飞机的参数加密）。 */
function aesEcb(encrypt, data, key) {
  const k = Buffer.isBuffer(key) ? key : Buffer.from(key);
  const d = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const cipher = encrypt ? nodeCrypto.createCipheriv(`aes-${k.length * 8}-ecb`, k, null) : nodeCrypto.createDecipheriv(`aes-${k.length * 8}-ecb`, k, null);
  cipher.setAutoPadding(true);
  return Buffer.concat([cipher.update(d), cipher.final()]);
}

const md5 = (data) => nodeCrypto.createHash('md5').update(data).digest('hex');
const sha1 = (data) => nodeCrypto.createHash('sha1').update(data).digest('hex');
const sha256 = (data) => nodeCrypto.createHash('sha256').update(data).digest('hex');
const hmacSha1 = (key, data) => nodeCrypto.createHmac('sha1', key).update(data).digest();

/** 解析登录协议用的 RSA 公钥：PEM 文本、裸 base64（SPKI 或 PKCS#1）、带/不带头尾均兼容（对应 LoginRsa._parse）。 */
function parseRsaPublicKey(value) {
  const { AppError } = require('./errors');
  const invalid = () => new AppError('无法读取官方登录加密公钥，请稍后重试');
  if (String(value).length > 8192) throw invalid();
  const body = String(value).replace(/-----BEGIN (?:RSA )?PUBLIC KEY-----|-----END (?:RSA )?PUBLIC KEY-----|\s/g, '');
  const der = Buffer.from(body, 'base64');
  let key = null;
  for (const type of ['spki', 'pkcs1']) {
    try {
      key = nodeCrypto.createPublicKey({ key: der, format: 'der', type });
      break;
    } catch {
      key = null;
    }
  }
  const details = key?.asymmetricKeyDetails;
  if (
    !details ||
    details.publicExponent === undefined ||
    (details.modulusLength < 1024 || details.modulusLength > 4096) ||
    details.publicExponent < 3n ||
    details.publicExponent % 2n === 0n ||
    details.publicExponent > 0xffffffffn
  ) {
    throw invalid();
  }
  return key;
}

/** RSAES-PKCS1-v1_5（JSEncrypt 同款），输出 Buffer（对应 LoginRsa._encrypt）。 */
function rsaEncryptRaw(publicKey, plain) {
  const key = typeof publicKey === 'string' ? parseRsaPublicKey(publicKey) : publicKey;
  const limit = (key.asymmetricKeyDetails.modulusLength - 112) / 8;
  requireThat(plain.length <= limit, '账号或密码过长');
  return nodeCrypto.publicEncrypt({ key, padding: nodeCrypto.constants.RSA_PKCS1_PADDING }, plain);
}

/** RSAES-PKCS1-v1_5，输出 base64（对应 LoginRsa.encrypt）。 */
function rsaEncrypt(publicKey, value) {
  return rsaEncryptRaw(publicKey, Buffer.from(String(value), 'utf8')).toString('base64');
}

/**
 * 天翼登录专用：UTF-16 码元逐个按 CESU-8 编码，输出小写 hex 且剥掉前导 00
 * （对应 LoginRsa.encryptTianyi）。
 */
function rsaEncryptTianyi(publicKey, value) {
  const bytes = [];
  for (const unit of String(value)) {
    const cp = unit.codePointAt(0);
    for (const code of cp > 0xffff ? [0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff)] : [cp]) {
      if (code < 0x80) bytes.push(code);
      else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      else bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  const out = rsaEncryptRaw(publicKey, Buffer.from(bytes));
  return out.toString('hex').replace(/^(?:00)+/, '');
}

/** RC4（百度 uinfo 解密）。 */
function rc4(key, data) {
  const k = Buffer.from(key);
  const s = Uint8Array.from({ length: 256 }, (_, i) => i);
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + s[i] + k[i % k.length]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
  }
  const out = Buffer.alloc(data.length);
  let i = 0;
  j = 0;
  for (let n = 0; n < data.length; n++) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
    out[n] = data[n] ^ s[(s[i] + s[j]) & 0xff];
  }
  return out;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();
/** 标准 CRC32（123 云盘签名头，对应 pan123.dart 的自实现 crc32）。 */
function crc32(value) {
  const buf = Buffer.from(String(value));
  let crc = 0xffffffff;
  for (const b of buf) crc = CRC32_TABLE[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

let nobleCache = null;
function noble() {
  if (!nobleCache) {
    const nobleSecp = require('@noble/secp256k1');
    // @noble/curves 自身不带哈希实现：同步 HMAC-SHA256 由 node:crypto 提供
    nobleSecp.etc.hmacSha256Sync = (key, ...msgs) => {
      const hmac = nodeCrypto.createHmac('sha256', key);
      for (const message of msgs) hmac.update(message);
      return new Uint8Array(hmac.digest());
    };
    nobleCache = nobleSecp;
  }
  return nobleCache;
}

/**
 * secp256k1 可恢复 ECDSA 签名（阿里云盘设备会话，对应 aliyun_signature.dart）：
 * 输入 32 字节摘要与 32 字节私钥，输出 65 字节 r‖s‖recovery（低 s 规范化，与 wenxi 一致）
 * 与未压缩公钥 hex（130 位，含 04 前缀）。
 */
function secp256k1Sign(messageHash, privateKey) {
  const { sign, getPublicKey } = noble();
  const priv = Buffer.from(privateKey).subarray(0, 32);
  const toBytes32 = (value) => {
    const out = Buffer.alloc(32);
    Buffer.from(value.toString(16).padStart(64, '0'), 'hex').copy(out);
    return out;
  };
  // prehash:false —— 入参已是 sha256 摘要。noble 2.x 默认会再做一次 SHA-256，
  // 那样签名对阿里无效（wenxi 是对算好的摘要直接签名）。
  const sig = sign(Buffer.from(messageHash), priv, { prehash: false });
  return {
    signature: Buffer.concat([toBytes32(sig.r), toBytes32(sig.s), Buffer.from([sig.recovery])]),
    publicKey: Buffer.from(getPublicKey(priv, false)).toString('hex'),
  };
}

/** 32 字节随机 secp256k1 私钥的 hex（对应 AliyunSignature.privateKey）。 */
function secp256k1PrivateKey() {
  const { utils } = noble();
  return Buffer.from(utils.randomPrivateKey()).toString('hex');
}

module.exports = {
  random,
  aesCbc,
  aesEcb,
  md5,
  sha1,
  sha256,
  hmacSha1,
  parseRsaPublicKey,
  rsaEncrypt,
  rsaEncryptRaw,
  rsaEncryptTianyi,
  rc4,
  crc32,
  secp256k1Sign,
  secp256k1PrivateKey,
};
