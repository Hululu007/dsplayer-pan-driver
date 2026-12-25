'use strict';
// 蓝奏云分享页解析。移植自 wenxi lib/data/providers/lanzou_protocol.dart（源自
// LanzouAPI 1.3.110 / LanZouCloud-API，MIT）。wenxi 用 package:html 解析 DOM；
// 本服务零依赖，等价实现为正则 + 字符串处理（局限见文件尾注）。
// 只读页面数据，不执行页面脚本。

const { requireThat } = require('../core/errors');
const { unescapeDisplayName } = require('../core/html');

/** 提取所有 <script> 内容（对应 document.querySelectorAll('script').map(text)）。 */
function scriptSources(source) {
  const out = [];
  for (const m of String(source).matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) out.push(m[1]);
  return out;
}

/** 去标签后的正文文本（对应 document.body.text；含 <head> 文本是已知近似）。 */
function bodyText(source) {
  return String(source)
    .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]*>/g, ' ');
}

/** 去掉元素内部标签后的文本（对应 Node.text），并解码常见实体。 */
function innerText(html) {
  return html == null ? '' : unescapeDisplayName(String(html).replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim());
}

/** class 属性含指定类名的第一个元素的内部 HTML（同标签嵌套的边界是已知近似）。 */
function classedHtml(source, className) {
  const re = new RegExp(`<([a-zA-Z][a-zA-Z0-9]*)\\b[^>]*\\bclass\\s*=\\s*("([^"]*)"|'([^']*)')[^>]*>`, 'g');
  for (const m of String(source).matchAll(re)) {
    const classes = (m[3] ?? m[4] ?? '').split(/\s+/);
    if (!classes.includes(className)) continue;
    const start = m.index + m[0].length;
    const close = String(source).indexOf(`</${m[1]}>`, start);
    return close < 0 ? '' : String(source).slice(start, close);
  }
  return null;
}

/** 解析锚点元素（href/title/onclick 属性 + 内部 HTML）。 */
function anchors(source) {
  const out = [];
  const attr = (attrs, name) => {
    const m = new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i').exec(attrs);
    return m ? (m[2] ?? m[3] ?? '') : null;
  };
  for (const m of String(source).matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)) {
    out.push({ attrs: m[1], href: attr(m[1], 'href'), title: attr(m[1], 'title'), onclick: attr(m[1], 'onclick'), inner: m[2] });
  }
  return out;
}

const escapeRe = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

class LanzouPage {
  /** @param {string} source */
  constructor(source) {
    this.document = String(source);
    this.script = LanzouPage.withoutComments(scriptSources(this.document).join('\n'));
    /** @type {Record<string, string>} */
    this.variables = {};
    for (const match of this.script.matchAll(/\b([A-Za-z_$][\w$]*)\s*=\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")/g)) {
      const value = LanzouPage.literal(match[2]);
      if (value !== null && value !== '') this.variables[match[1]] = value;
    }
    for (const match of this.script.matchAll(/\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(\d+)\s*(?:;|,|$)/g)) {
      if (!(match[1] in this.variables)) this.variables[match[1]] = match[2];
    }
  }

  /** 个人盘 mydisk 页的 uid/vei（lanzou_protocol.dart:31-45）。 */
  get accountParameters() {
    const fields = this.properties(this.script);
    const uid =
      /uid=([^'"&;\s]+)/.exec(this.script)?.[1] ?? fields.uid ?? this.variables.uid ?? '';
    const vei = fields.vei ?? this.variables.vei ?? '';
    requireThat(
      /^\d{1,20}$/.test(uid) && /^[A-Za-z0-9_-]{1,128}$/.test(vei),
      '蓝奏登录尚未完成，请在网页登录后进入文件列表',
    );
    return { uid, vei };
  }

  get passwordRequired() {
    return (
      /\bfunction\s+down_p\s*\(/.test(this.script) ||
      /<input\b[^>]*type\s*=\s*["']?password/i.test(this.document)
    );
  }

  get unavailable() {
    return /文件(?:夹)?取消分享了|文件(?:夹)?不存在|文件(?:夹)?已取消分享|来晚了.*取消/.test(bodyText(this.document));
  }

  get folderPasswordRequired() {
    return /id\s*=\s*["']?(pwdload|passwddiv)["']?/i.test(this.document) || this.passwordRequired;
  }

  get isFolder() {
    return /(?:\burl|['"]url['"])\s*:\s*['"](?:\.\/|\/)?filemoreajax\.php(?:\?[^'"]*)?['"]/.test(this.script);
  }

  get folderName() {
    const title = /\bdocument\.title\s*=\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[A-Za-z_$][\w$]*)/.exec(this.script)?.[1];
    for (const value of [
      title === undefined ? null : LanzouPage.literal(title) ?? this.variables[title],
      innerText(classedHtml(this.document, 'user-title')),
      this.name,
    ]) {
      const text = String(value ?? '').trim();
      if (text && text.length <= 1024 && text !== '蓝奏云') return text;
    }
    return '蓝奏云文件夹';
  }

  /** 只有现行模板会在 50 条的短页显式停住；未知模板仍以接口终止响应为准。 */
  get folderPageSize() {
    for (const match of this.script.matchAll(/\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\.text\s*;/g)) {
      const rows = escapeRe(match[1]);
      if (
        new RegExp(
          `\\bif\\s*\\(\\s*${rows}\\.length\\s*<\\s*50\\s*\\)\\s*\\{\\s*` +
            `document\\.getElementById\\(\\s*['"]filemore['"]\\s*\\)\\.style\\.display\\s*=\\s*['"]none['"]`,
        ).test(this.script.slice(match.index + match[0].length))
      ) {
        return 50;
      }
    }
    return null;
  }

  /** 公开文件夹页供给 filemoreajax.php 的字段（lanzou_protocol.dart:96-129）。 */
  folderParameters(passcode) {
    requireThat(!this.folderPasswordRequired || (passcode ?? '') !== '', '此蓝奏分享需要提取码，请填写后重新解析');
    requireThat(this.isFolder, '蓝奏文件夹页面格式已变化，请稍后重试');
    const objects = [...this.script.matchAll(/\bdata\s*:\s*\{([^{}]*)\}/gs)].map((match) => this.properties(match[1]));
    const fields = objects.filter((f) => ['lx', 'fid', 't', 'k'].every((key) => (f[key] ?? '') !== '')).pop() ?? null;
    requireThat(
      fields !== null &&
        /^\d{1,2}$/.test(fields.lx) &&
        /^\d{1,20}$/.test(fields.fid) &&
        fields.t.length <= 128 &&
        fields.k.length <= 4096 &&
        !/[\x00-\x1f]/.test(`${fields.t}${fields.k}`),
      '蓝奏文件夹缺少列表参数，请稍后重试',
    );
    return { lx: fields.lx, fid: fields.fid, t: fields.t, k: fields.k, pwd: passcode ?? '' };
  }

  /** VIP 文件夹页把嵌套子文件夹放在 AJAX 列表之外（lanzou_protocol.dart:131-138）。 */
  get subfolders() {
    const doc = this.document;
    const marker = /\bclass\s*=\s*["'][^"']*mbxfolder[^"']*["']/gi;
    const positions = [...doc.matchAll(marker)].map((m) => m.index);
    const out = [];
    for (let i = 0; i < positions.length; i++) {
      const segment = doc.slice(positions[i], i + 1 < positions.length ? positions[i + 1] : doc.length);
      for (const anchor of anchors(segment)) {
        if (!anchor.href) continue;
        out.push({ url: anchor.href.trim(), name: LanzouPage.folderLabel(anchor).trim() });
      }
    }
    return out;
  }

  /** .filename 子元素文本；filesize 徽标不算名称（lanzou_protocol.dart:140-144）。 */
  static folderLabel(anchor) {
    if (/\bclass\s*=\s*["'][^"']*filesize[^"']*["']/i.test(anchor.attrs)) return '';
    const nested = /<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*class\s*=\s*["'][^"']*filename[^"']*["'][^>]*>([\s\S]*?)<\/\1>/i.exec(anchor.inner);
    return innerText(nested ? nested[2] : anchor.inner);
  }

  /** '1.2 MB' → 字节数（显示用，不作完整性校验）。 */
  static sizeFromLabel(label) {
    const match = /^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)(?:i?B)?\s*$/i.exec(String(label ?? ''));
    if (!match) return 0;
    const value = parseFloat(match[1]);
    if (!Number.isFinite(value)) return 0;
    const power = Math.max(0, ['', 'K', 'M', 'G', 'T'].indexOf(match[2].toUpperCase()));
    return Math.round(Math.min(Math.max(value * 1024 ** power, 0), 2 ** 53));
  }

  get name() {
    const divB = classedHtml(this.document, 'b');
    const title = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(this.document)?.[1];
    const candidates = [
      innerText(classedHtml(this.document, 'n_box_3fn')),
      innerText(
        /<div\b[^>]*style\s*=\s*["'][^"']*font-size\s*:\s*30px[^"']*["'][^>]*>([\s\S]*?)<\/div>/i.exec(this.document)?.[1] ?? null,
      ),
      this.variables.filename,
      divB === null ? '' : innerText(/<span\b[^>]*>([\s\S]*?)<\/span>/i.exec(divB)?.[1] ?? ''),
      title === undefined ? '' : innerText(title).replace(/\s*[-—|]\s*蓝奏(?:云|网盘).*$/i, ''),
    ];
    for (const text of candidates) {
      const value = String(text ?? '').trim();
      if (value && value.length <= 1024 && value !== '蓝奏云') return value;
    }
    return '';
  }

  /** 页面尺寸是取整的展示值，绝不用于完整性校验（lanzou_protocol.dart:186-200）。 */
  get displaySize() {
    const meta = /<meta\b[^>]*name\s*=\s*["']description["'][^>]*>/i.exec(this.document)?.[0] ?? '';
    const description = /\bcontent\s*=\s*("([^"]*)"|'([^']*)')/i.exec(meta);
    const text = `${innerText(classedHtml(this.document, 'n_filesize'))} ${innerText(description?.[2] ?? description?.[3] ?? '')} ${bodyText(this.document)}`;
    const match = /(?:文件大小|大小)\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)(?:i?B)?\b/i.exec(text);
    if (!match) return 0;
    const value = parseFloat(match[1]);
    const power = Math.max(0, ['', 'K', 'M', 'G', 'T'].indexOf(match[2].toUpperCase()));
    return Math.round(Math.min(Math.max(value * 1024 ** power, 0), 2 ** 53));
  }

  get iframes() {
    const out = [];
    for (const m of this.document.matchAll(/<iframe\b[^>]*\bsrc\s*=\s*("([^"]*)"|'([^']*)')/gi)) {
      const value = (m[2] ?? m[3] ?? '').trim();
      if (value) out.push(value);
    }
    return out;
  }

  get iframe() {
    return this.iframes[0] ?? '';
  }

  get ajaxUrl() {
    return this.ajaxUrls[0] ?? '';
  }

  /**
   * 下载接口端点：主端点在前，同别名分支的候选随后（lanzou_protocol.dart:212-251）。
   * 只解析纯变量赋值；不评估页面脚本。
   */
  get ajaxUrls() {
    /** @type {Record<string, string[]>} */
    const aliases = {};
    for (const match of this.script.matchAll(/\b([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;/g)) {
      (aliases[match[1]] ??= []).push(match[2]);
    }
    const resolve = (name, seen) => {
      if (seen.size >= 32 || seen.has(name)) return [];
      seen.add(name);
      const literal = this.variables[name];
      if (literal !== undefined) return [literal];
      const values = [];
      for (const target of (aliases[name] ?? []).slice().reverse()) {
        values.push(...resolve(target, new Set(seen)));
        if (values.length >= 32) break;
      }
      return values.slice(0, 32);
    };
    for (const match of this.script.matchAll(
      /(?:\burl|['"]url['"])\s*:\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[A-Za-z_$][\w$]*)/g,
    )) {
      const literal = LanzouPage.literal(match[1]);
      const candidates = literal === null ? resolve(match[1], new Set()) : [literal];
      const endpoints = new Set();
      for (const value of candidates) {
        let uri = null;
        try {
          uri = new URL(value, 'https://lanzou.local/');
        } catch {
          uri = null;
        }
        if (uri && /(?:^|\/)ajax(?:m|files?)\.php$/.test(uri.pathname) && /^\d+$/.test(uri.searchParams.get('file') ?? '')) {
          endpoints.add(value);
        }
      }
      if (endpoints.size) return [...endpoints];
    }
    return [];
  }

  /**
   * 「验证后下载」固定表单：down_r(2)（lanzou_protocol.dart:253-277）。
   * 真正的图片/交互式挑战不在这里解。
   */
  get downloadConfirmation() {
    if (!/\bfunction\s+down_r\s*\(\s*el\s*\)/.test(this.script) || !/\burl\s*:\s*['"](?:\.\/)?ajax\.php['"]/.test(this.script)) {
      return null;
    }
    for (const match of this.script.matchAll(/\bdata\s*:\s*\{([^{}]*)\}/gs)) {
      const fields = this.properties(match[1]);
      const file = fields.file ?? '';
      const sign = fields.sign ?? '';
      if (file && file.length <= 8192 && sign && sign.length <= 4096) {
        return { file, el: '2', sign };
      }
    }
    return null;
  }

  /** ajaxm.php 的请求参数（lanzou_protocol.dart:279-310）。 */
  parameters(passcode) {
    const objects = [...this.script.matchAll(/\bdata\s*:\s*\{([^{}]*)\}/gs)].map((match) => this.properties(match[1]));
    const withAction = objects.filter((fields) => fields.action === 'downprocess');
    // wenxi lanzou_protocol.dart:287-291 取「sign 非空」的最后一个（防注释 decoy）
    const fields = withAction.filter((f) => (f.sign ?? '') !== '').pop() ?? {};
    const sign = fields.sign ?? this.variables.wp_sign ?? '';
    requireThat(sign && this.ajaxUrl, '蓝奏分享页面格式已变化，请稍后重试');
    if (this.passwordRequired) {
      requireThat((passcode ?? '') !== '', '此蓝奏分享需要提取码，请填写后重新解析');
      return { action: 'downprocess', sign, p: passcode, kd: '1' };
    }
    const ajaxData = this.variables.ajaxdata ?? fields.signs ?? '';
    const key = fields.websignkey ?? ajaxData;
    requireThat(key, '蓝奏分享页面缺少下载参数，请稍后重试');
    return {
      action: 'downprocess',
      sign,
      ...(ajaxData ? { signs: ajaxData } : {}),
      websignkey: key,
      websign: fields.websign ?? '',
      kd: '1',
      ves: '1',
    };
  }

  /** data:{...} 对象里的属性表（字符串字面量 / 变量 / 数字）。 */
  properties(source) {
    const result = {};
    for (const match of String(source ?? '').matchAll(
      /(?:['"]([A-Za-z_$][\w$]*)['"]|([A-Za-z_$][\w$]*))\s*:\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|[A-Za-z_$][\w$]*|\d+)/g,
    )) {
      const value = match[3];
      const resolved = LanzouPage.literal(value) ?? this.variables[value] ?? (/^\d+$/.test(value) ? value : null);
      if (resolved !== null) result[match[1] ?? match[2]] = resolved;
    }
    return result;
  }

  /** 解析字符串字面量的转义，不评估表达式或 JS（lanzou_protocol.dart:327-346）。 */
  static literal(token) {
    if (typeof token !== 'string' || token.length < 2 || !["'", '"'].includes(token[0])) return null;
    return token
      .substring(1, token.length - 1)
      .replace(/\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)/g, (match) => {
        const escape = match.substring(1);
        if ((escape.startsWith('u') && escape.length === 5) || (escape.startsWith('x') && escape.length === 3)) {
          return String.fromCharCode(parseInt(escape.substring(1), 16));
        }
        return { n: '\n', r: '\r', t: '\t' }[escape] ?? escape;
      });
  }

  /** 保留字符串与注释边界的注释剥离（lanzou_protocol.dart:348-378）。 */
  static withoutComments(source) {
    let result = '';
    let quote = null;
    for (let i = 0; i < source.length; i++) {
      const char = source[i];
      const next = i + 1 < source.length ? source[i + 1] : '';
      if (quote !== null) {
        result += char;
        if (char === '\\' && next) {
          result += next;
          i++;
        } else if (char === quote) {
          quote = null;
        }
      } else if (char === "'" || char === '"' || char === '`') {
        quote = char;
        result += char;
      } else if (char === '/' && next === '/') {
        while (i < source.length && source[i] !== '\n') i++;
        result += '\n';
      } else if (char === '/' && next === '*') {
        const end = source.indexOf('*/', i + 2);
        i = end < 0 ? source.length : end + 1;
        result += ' ';
      } else {
        result += char;
      }
    }
    return result;
  }
}

/** 固定的 acw_sc__v2 变换（LanzouAPI 同款，不执行 JS）。返回 null 表示不是挑战页。 */
function lanzouChallengeCookie(source) {
  const arg = /\bvar\s+arg1\s*=\s*['"]([0-9a-f]{40})['"]/.exec(String(source ?? ''))?.[1];
  if (arg === undefined) return null;
  const positions = [
    15, 35, 29, 24, 33, 16, 1, 38, 10, 9, 19, 31, 40, 27, 22, 23, 25, 13, 6, 11, 39, 18, 20, 8, 14, 21, 32, 26, 2, 30,
    7, 4, 17, 5, 3, 28, 34, 37, 12, 36,
  ];
  const mask = '3000176000856006061501533003690027800375';
  const shuffled = positions.map((i) => arg[i - 1]).join('');
  const out = [];
  for (let i = 0; i < mask.length; i += 2) {
    out.push((parseInt(shuffled.substring(i, i + 2), 16) ^ parseInt(mask.substring(i, i + 2), 16)).toString(16).padStart(2, '0'));
  }
  return out.join('');
}

module.exports = { LanzouPage, lanzouChallengeCookie, bodyText, scriptSources };
