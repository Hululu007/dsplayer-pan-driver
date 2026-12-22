# NOTICE

本服务（dsplayer-pan-driver）的网盘协议实现**逐家移植自** [z7786/wenxi](https://github.com/z7786/wenxi)（文析助手，AGPL-3.0-only），移植基线 commit `97d6a05`（2.4.5）。各驱动文件头部的 `portedFrom` 记录了对应的上游源文件。

因此本服务整体按 **GNU AGPL 第 3 版**（AGPL-3.0-only）发布，见 `LICENSE`。上游版权声明归原作者所有，本服务不将其改写为自己的声明。

## 上游来源（照抄 wenxi `assets/licenses/THIRD_PARTY_NOTICES.md` 的参考关系）

| 网盘 / 模块 | wenxi 注明的参考来源 | 许可 |
|---|---|---|
| 蓝奏云（单文件解析） | LanzouAPI 1.3.110（MHanL） | 见上游 |
| 蓝奏云（文件夹解析） | LanZouCloud-API（zaxtyson） | 见上游 |
| 蓝奏云优享版、腾讯微云、中国联通云盘 | OpenList（固定提交 893457cd…） | AGPL-3.0 |
| 115 网盘 m115 线协议 | SheltonZhu/115driver | MIT |
| PikPak | NihilDigit/pikpak-kotlin | MIT |
| 光鸭云盘、阿里云盘 | gaozhangmin/boxplayer（提交 80d1be6d…） | GPL-3.0 |
| 微云 / 联通 / 移动 协议结构与加密参数 | foxxorcat/weiyun-sdk-go、OpenListTeam/wopan-sdk-go、foxxorcat/mopan-sdk-go（仅协议参考，未打包二进制） | Apache-2.0 |
| 夸克快传播放授权 | MoePal 4.3.0 的调用点（仅复用协议字段） | — |

## 本服务相对上游的改造（非协议改动）

- **无状态化**：wenxi 的 CredentialStore / 账号版本比对，替换为「壳每次请求带 `auth`，响应回 `authPatch`，由壳写回」。请求地址、请求头、判据、重试节奏、Cookie 刷新、错误文案原样保留。
- **UI 回调 → HTTP**：wenxi 里由 Flutter 页面完成的环节（WebView 登录采集、验证码页、二维码展示）改为服务返回 `need_web` / 登录 step，由壳执行后回传。
- **未移植**：上传、删除、移动、重命名、建分享、口令解析、下载内核、夸克移动端转存路线、UC TV 授权。

各家的许可全文见上游仓库 `wenxi/assets/licenses/`。
