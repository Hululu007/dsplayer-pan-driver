'use strict';
// 对应 wenxi lib/core/html_entities.dart 的 unescapeDisplayName：只解码完整的
// 字符引用，用于显示名；远端文件操作仍用原始名。
// 偏差说明：wenxi 用 package:html 的实体表；本服务零依赖，命名实体只覆盖最常见
// 的 5 个，数字引用（&#123; / &#x1F306;）全量支持。

const ENTITY = /&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);/g;
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0' };

/**
 * @param {string} name
 * @returns {number} 码点；非法返回 -1
 */
function codePoint(name) {
  if (name[0] === '#') {
    const hex = name[1] === 'x' || name[1] === 'X';
    const n = parseInt(name.slice(hex ? 2 : 1), hex ? 16 : 10);
    // 代理区 / 超出 Unicode / 0 非法（与 html 解析器口径一致）
    if (Number.isNaN(n) || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) || n === 0) return -1;
    return n;
  }
  const v = NAMED[name];
  return v === undefined ? -1 : v.codePointAt(0);
}

/** @param {string} name */
const unescapeDisplayName = (name) =>
  name.replace(ENTITY, (match) => {
    const n = codePoint(match.slice(1, -1));
    return n < 0 ? match : String.fromCodePoint(n);
  });

module.exports = { unescapeDisplayName };
