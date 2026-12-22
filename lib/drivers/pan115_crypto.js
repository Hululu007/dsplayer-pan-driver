'use strict';
// 115 m115 线协议。逐字节照抄 wenxi lib/data/providers/pan115_crypto.dart 的 Pan115Cipher
// （改编自 SheltonZhu/115driver，MIT，许可见 NOTICE.md）。
// 随机 16 字节 key + XOR/倒排派生 + RSA-PKCS1 分块（块内随机填充）。
// transform 参数仅供测试注入（替换 modPow 实现），协议行为与上游一致。

const crypto = require('node:crypto');
const { AppError, requireThat } = require('../core/errors');

/** 1024 位模数（pan115_crypto.dart:18-24）。 */
const N = BigInt(
  '0x8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b86021' +
    '36477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad633' +
    '8c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f1' +
    '0a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683',
);
const EXPONENT = 65537n;

/** 168 字节固定种子表（pan115_crypto.dart:25-170）。 */
const SEED = [
  0xf0, 0xe5, 0x69, 0xae, 0xbf, 0xdc, 0xbf, 0x8a, 0x1a, 0x45, 0xe8, 0xbe, 0x7d, 0xa6, 0x73, 0xb8, 0xde, 0x8f, 0xe7, 0xc4,
  0x45, 0xda, 0x86, 0xc4, 0x9b, 0x64, 0x8b, 0x14, 0x6a, 0xb4, 0xf1, 0xaa, 0x38, 0x01, 0x35, 0x9e, 0x26, 0x69, 0x2c, 0x86,
  0x00, 0x6b, 0x4f, 0xa5, 0x36, 0x34, 0x62, 0xa6, 0x2a, 0x96, 0x68, 0x18, 0xf2, 0x4a, 0xfd, 0xbd, 0x6b, 0x97, 0x8f, 0x4d,
  0x8f, 0x89, 0x13, 0xb7, 0x6c, 0x8e, 0x93, 0xed, 0x0e, 0x0d, 0x48, 0x3e, 0xd7, 0x2f, 0x88, 0xd8, 0xfe, 0xfe, 0x7e, 0x86,
  0x50, 0x95, 0x4f, 0xd1, 0xeb, 0x83, 0x26, 0x34, 0xdb, 0x66, 0x7b, 0x9c, 0x7e, 0x9d, 0x7a, 0x81, 0x32, 0xea, 0xb6, 0x33,
  0xde, 0x3a, 0xa9, 0x59, 0x34, 0x66, 0x3b, 0xaa, 0xba, 0x81, 0x60, 0x48, 0xb9, 0xd5, 0x81, 0x9c, 0xf8, 0x6c, 0x84, 0x77,
  0xff, 0x54, 0x78, 0x26, 0x5f, 0xbe, 0xe8, 0x1e, 0x36, 0x9f, 0x34, 0x80, 0x5c, 0x45, 0x2c, 0x9b, 0x76, 0xd5, 0x1b, 0x8f,
  0xcc, 0xc3, 0xb8, 0xf5,
];
/** 12 字节客户端常量（pan115_crypto.dart:171-184）。 */
const CLIENT = [0x78, 0x06, 0xad, 0x4c, 0x33, 0x86, 0x5d, 0x18, 0x4c, 0x01, 0x3f, 0x46];

/** (seed[i] + SEED[size*i]) & 255 再异或 SEED[size*(size-i-1)]（pan115_crypto.dart:185-188）。 */
function derive(seed, size) {
  return Array.from({ length: size }, (_, i) => ((seed[i] + SEED[size * i]) & 255) ^ SEED[size * (size - i - 1)]);
}

/** data[i] ^ key[(i < mod ? i : i - mod) % key.length]，mod = len % 4（pan115_crypto.dart:189-195）。 */
function xor(data, key) {
  const mod = data.length % 4;
  return Array.from(data, (b, i) => (b & 255) ^ key[(i < mod ? i : i - mod) % key.length]);
}

/** BigInt modPow（RSA 的公钥运算）。 */
function modPow(base, exponent, modulus) {
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

/** RSA-PKCS1 公钥运算：输出固定 128 字节（pan115_crypto.dart:197-211）。 */
function rsa(bytes) {
  let value = 0n;
  for (const b of bytes) value = (value << 8n) | BigInt(b & 255);
  requireThat(value < N, '115 加密响应无效');
  const hex = modPow(value, EXPONENT, N).toString(16).padStart(256, '0');
  return Array.from({ length: 128 }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

class Pan115Cipher {
  /**
   * @param {{key?: number[], random?: () => number, transform?: (bytes: number[]) => number[]}} [options]
   *   random 返回 1..255 的填充字节；transform 默认 rsa，仅测试注入。
   */
  constructor({ key, random, transform } = {}) {
    this.key = key ?? Array.from(crypto.randomBytes(16));
    this.random = random ?? (() => crypto.randomInt(1, 256));
    this.transform = transform ?? rsa;
    requireThat(this.key.length === 16 && this.key.every((b) => b >= 0 && b < 256), '115 加密参数无效');
  }

  /** 编码请求载荷（pan115_crypto.dart:213-238）。 @param {Record<string, any>} payload */
  encode(payload) {
    const json = Buffer.from(JSON.stringify(payload), 'utf8');
    const inner = xor(Array.from(xor(Array.from(json), derive(this.key, 4))).reverse(), CLIENT);
    const bytes = [...this.key, ...inner];
    const output = [];
    for (let offset = 0; offset < bytes.length; offset += 117) {
      const part = bytes.slice(offset, Math.min(offset + 117, bytes.length));
      const block = [0, 2];
      for (let i = 0; i < 125 - part.length; i++) block.push(this.random());
      block.push(0, ...part);
      output.push(...this.transform(block));
    }
    return Buffer.from(output).toString('base64');
  }

  /** 解密响应（pan115_crypto.dart:240-269）。 @param {string} encoded @returns {Record<string, any>} */
  decode(encoded) {
    try {
      requireThat(String(encoded).length <= 1024 * 1024, '115 下载响应过大');
      const bytes = Buffer.from(String(encoded), 'base64');
      requireThat(bytes.length > 0 && bytes.length % 128 === 0, '115 加密响应长度无效');
      const output = [];
      for (let offset = 0; offset < bytes.length; offset += 128) {
        const block = this.transform(Array.from(bytes.subarray(offset, offset + 128)));
        const separator = block.indexOf(0, 2);
        requireThat(
          block[0] === 0 && (block[1] === 1 || block[1] === 2) && separator >= 10,
          '115 加密响应填充无效',
        );
        output.push(...block.slice(separator + 1));
      }
      requireThat(output.length > 16, '115 下载响应为空');
      const decoded = xor(
        Array.from(xor(output.slice(16), derive(output.slice(0, 16), 12))).reverse(),
        derive(this.key, 4),
      );
      const result = JSON.parse(Buffer.from(decoded).toString('utf8'));
      requireThat(result && typeof result === 'object' && !Array.isArray(result), '115 下载响应格式无效');
      return result;
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError('115 下载响应无法解密，请重试');
    }
  }
}

module.exports = { Pan115Cipher, derive, xor, rsa, N, SEED, CLIENT };
