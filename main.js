'use strict';
// 服务包入口（build.mjs 打包起点）：无条件启动。
//
// 不能靠 `require.main === module` 判定「我是入口」——DsPlayer 在 Android 上
// 对 sdcard 上的 CJS 入口走 FUSE 绕行引导器（Module._load hook 加载），那种
// 加载方式下 require.main 是引导器而非本模块，判断恒假 → main() 从不执行、
// 进程零输出退出码 0（2026-12-23 小米真机实锤）。server.js 里的同名判断只
// 服务「直接 node server.js」与测试 require。
require('./server.js').start();
