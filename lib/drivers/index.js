'use strict';
// 驱动注册表。每家一个文件，按家独立版本（meta().version）。
// ALIASES：Web 源页面传来的网盘类型名 → 本服务驱动 id（与「玩偶盘搜」的
// panHtmlCanonicalType 输出一致；移动云盘页面传 mobile，本服务驱动 id 为 c139）。

const { QuarkDriver } = require('./quark');
const { UcDriver } = require('./uc');
const { AliyunDriver } = require('./aliyun');
const { BaiduDriver } = require('./baidu');
const { WeiyunDriver } = require('./weiyun');
const { FeijipanDriver } = require('./feijipan');
const { PikPakDriver } = require('./pikpak');
const { XunleiDriver } = require('./xunlei');
const { Pan115Driver } = require('./pan115');
const { TianyiDriver } = require('./tianyi');
const { GuangyaDriver } = require('./guangya');
const { Pan123Driver } = require('./pan123');
const { C139Driver } = require('./c139');
const { WopanDriver } = require('./wopan');
const { LanzouDriver } = require('./lanzou');
const { ILanzouDriver } = require('./ilanzou');
const { CtfileDriver } = require('./ctfile');

/** @param {{now?: () => number, stageCleanup?: Function, runCleanup?: Function}} deps */
function createDrivers(deps) {
  return {
    quark: new QuarkDriver(deps),
    uc: new UcDriver(deps),
    aliyun: new AliyunDriver(deps),
    baidu: new BaiduDriver(deps),
    weiyun: new WeiyunDriver(deps),
    feijipan: new FeijipanDriver(deps),
    pikpak: new PikPakDriver(deps),
    xunlei: new XunleiDriver(deps),
    115: new Pan115Driver(deps),
    tianyi: new TianyiDriver(deps),
    guangya: new GuangyaDriver(deps),
    123: new Pan123Driver(deps),
    c139: new C139Driver(deps),
    wopan: new WopanDriver(deps),
    lanzou: new LanzouDriver(deps),
    ilanzou: new ILanzouDriver(deps),
    ctfile: new CtfileDriver(deps),
  };
}

/** 对外展示顺序（照 wenxi README「支持网盘」的排列）。JS 对象里形如数字的键会排到最前，不能直接用 Object.values。 */
const ORDER = [
  'quark',
  'uc',
  'xunlei',
  'baidu',
  '123',
  'c139',
  'tianyi',
  'guangya',
  'aliyun',
  'lanzou',
  'wopan',
  '115',
  'ctfile',
  'ilanzou',
  'weiyun',
  'feijipan',
  'pikpak',
];

const ALIASES = {
  quark: 'quark',
  uc: 'uc',
  aliyun: 'aliyun',
  baidu: 'baidu',
  xunlei: 'xunlei',
  123: '123',
  pan123: '123',
  115: '115',
  pan115: '115',
  tianyi: 'tianyi',
  mobile: 'c139',
  139: 'c139',
  yidong: 'c139',
  guangya: 'guangya',
  pikpak: 'pikpak',
  weiyun: 'weiyun',
  feijipan: 'feijipan',
  wopan: 'wopan',
  lanzou: 'lanzou',
  lanzous: 'lanzou',
  ilanzou: 'ilanzou',
  ctfile: 'ctfile',
};

/** @param {string} type @returns {string|null} */
function canonical(type) {
  const key = String(type ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\s_-]+/g, '');
  return ALIASES[key] ?? null;
}

module.exports = { createDrivers, canonical, ALIASES, ORDER };
