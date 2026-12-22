# dsplayer-pan-driver

DsPlayer 的网盘驱动服务。一个独立的 Node.js 进程，通过本机回环 HTTP 给 DsPlayer 壳子提供：17 家网盘的**登录、账号探测、分享链接检测、分享解析与列目录、取播放直链**。

协议实现逐家移植自 [z7786/wenxi](https://github.com/z7786/wenxi)（文析助手），**不自行发明协议**；某家接口变了，以 wenxi 的修复为准同步过来。许可 **AGPL-3.0-only**（见 `LICENSE`、`NOTICE.md`）。

## 进度（v1.0.0：17 家全部移植）

全部照 wenxi commit `97d6a05` 移植；离线用例 343 例全过，本机起服务对 17 家逐条真连冒烟通过。**真实账号的登录 → 播放端到端尚未验收**（需 DsPlayer 壳侧接线后用真实账号逐家过）。

| 家 | 登录方式 | 检测 | 分享解析 | 取链 | 备注 |
|---|---|---|---|---|---|
| 夸克 | 网页 / 扫码 / 短信 / 直填 | ✓ | ✓（游客） | ✓（转存 + 快传） | 与 wenxi 逐行审计过 |
| UC | 网页 / 直填 | ✓ | ✓（游客） | ✓ | TV 扫码授权未做 |
| 阿里云盘 | 网页 / 直填 | ✓ | ✓（游客） | ✓（转存） | 含 OpenList OAuth 播放路线；快传链接不可取链（同 wenxi） |
| 百度网盘 | 网页 / 短信 / 扫码 / 直填 | ✓ | ✓（游客） | ✓（转存 + SAPI） | 公益解析路线未做 |
| 迅雷 | 网页 / 密码 / 短信 | ✓ | ✓（须登录） | ✓（转存） | 口令解析未做 |
| 123 云盘 | 网页 / 密码 / 直填 | ✓ | ✓（游客） | ✓（转存） | |
| 移动云盘 | 网页 | ✓ | ✓（游客） | ✓（转存） | 口令链接（`?linkCode=`）未做 |
| 天翼云盘 | 网页 / 密码 | ✓ | ✓（游客） | ✓ | 家庭云未做 |
| 光鸭 | 网页 / 短信 / 密码 / 直填 | ✓ | ✓（游客） | ✓ | |
| 蓝奏云 | 网页 / 密码 / 直填 | — | ✓（游客） | ✓ | 页面解析用正则等价实现 |
| 联通云盘 | 网页 / 短信 / 直填 | ✓ | ✓（根目录游客） | ✓（须登录） | |
| 115 | 网页 / 直填 | ✓ | ✓（须登录） | ✓ | |
| 城通 | 网页 / 密码 / 直填 | — | ✓（游客） | ✓ | 图片验证码 / altcha / turnstile 走壳 |
| 蓝奏优享 | 网页 / 密码 / 直填 | — | — | ✓（个人盘） | wenxi 本身不支持分享解析 |
| 腾讯微云 | 网页 / 直填 | — | — | ✓（个人盘） | wenxi 本身不支持分享解析 |
| 小飞机 | 网页 / 密码 / 直填 | — | ✓（游客） | ✓ | |
| PikPak | 网页 / 密码 / 直填 | — | ✓（游客） | ✓（转存） | |

## 运行

```bash
npm install                   # 仅一个运行时依赖 @noble/secp256k1（打包时内联，产物零 node_modules）
npm start                     # node server.js
PORT=5870 PAN_DRIVER_DATA=/some/dir node server.js
npm test                      # 离线用例 343 例（不触网）
npm run build                 # 单文件 bundle + 市场服务包 → dist/dsplayer-pan-driver-<版本>.zip
node scripts/smoke.mjs --live # 把 zip 解到隔离目录启动并逐接口冒烟（--live 追加一条真连夸克）
```

环境变量：

| 变量 | 作用 |
|---|---|
| `PORT` | 监听端口（缺省 0 = 系统分配），只绑 `127.0.0.1` |
| `PAN_DRIVER_TOKEN` | 鉴权令牌；缺省随机生成。两种情况都写入 `<数据目录>/token`，壳从该文件读取 |
| `PAN_DRIVER_DATA` | 数据目录：存 `token` 与 `pending-cleanup.json`（待清理的转存临时目录登记）。**不含任何凭据** |
| `PAN_DRIVER_READ_RETRIES` | 取链操作内读请求的重试预算，缺省 64（与 wenxi 一致） |

DsPlayer 侧经市场服务类插件机制安装（`type=server`，同 drpy-node / 弹幕插件）：zip 根部放 `server.json`，`workDir/pan-driver/index.js` 为入口。

## 凭据模型

服务**无状态、不落盘凭据**。壳每次请求带 `auth`（该账号的凭据字段），服务在使用中吸收服务端刷新的 Cookie / token，并在响应的 `authPatch` 里带回，壳写回 Hive。登录进行中的临时会话只存内存，10 分钟过期。

## 接口

除 `GET /health` 外都要 `Authorization: Bearer <token>`。成功 `{"ok":true,"data":…}`；失败 `{"ok":false,"error":{code,message,retryable}}`。

| 接口 | 入参 | 说明 |
|---|---|---|
| `GET /health` | — | 名称、版本、各驱动版本 |
| `GET /drives` | — | 每家的元信息 + 网页登录目标 |
| `POST /drives/:id/login/start` | `{mode, input}` | 返回登录 step；需要网页时回 **409** `need_web` |
| `POST /drives/:id/login/poll` | `{flowId, input}` | 轮询；`input.webResult` 回传壳采集的结果 |
| `POST /drives/:id/probe` | `{auth}` | 账号是否有效 |
| `POST /pan/check` | `{items:[{type,url,password}]}` | 批量判分享有效性，结果与入参一一对应（`fm.pan.check`） |
| `POST /pan/share/resolve` | `{type,url,password,auth?}` | 分享元信息 + 根目录文件 |
| `POST /pan/share/list` | `{type,share,parent,auth?}` | 子目录 |
| `POST /pan/share/file_url` | `{type,share,file,auth,forPlayback}` | 直链 + 必带请求头 + 清理令牌 |
| `POST /pan/cleanup` | `{token}` | 播放结束后清理转存的临时目录 |
| `POST /drives/:id/list` / `file_url` | `{parent|file, auth}` | 个人盘（壳侧接线为占位） |

登录 step：`web`（壳开 WebView 采集）/ `qrcode`（壳渲染 `content` 并轮询）/ `sms`（壳收验证码后轮询）/ `done`（`credentials` 交壳保存）。

`check` 的 `state`：`ok` / `bad` / `locked` / `uncertain` / `unsupported`。检测匿名进行，绝不带账号 Cookie；接口限频或异常一律 `uncertain`，不误判成失效。

`share/file_url` 的 `forPlayback`：`true`（缺省）对应 wenxi 的 `playback()`；`false` 对应 `download()`——夸克/UC 会先试免转存分享直链（夸克游客 50MB 内可用），不可用再回退转存。壳侧无账号时可传 `false`。

`share/resolve` 遇到托管验证（城通 altcha / turnstile）回 409 `need_web`；壳完成采集后把结果放 `webResult` 重发同一请求。

## 已知未做与出入（相对 wenxi）

- **口令解析全部未做**：夸克 / UC 口令密钥是 wenxi 构建期注入的；迅雷、移动的口令解析不在范围内。
- **管理类操作未做**：上传、建分享、重命名 / 移动 / 删除、秒传。
- **各家的专属支线未做**：UC TV 扫码授权与「可播放版本」下载、百度公益解析路线、阿里快传整包转存（快传链接不可取链，同 wenxi）、阿里官方页内代填账号密码、天翼家庭云、联通家庭空间、移动 `?linkCode=` 口令链接、蓝奏 listPage 游标通道、城通多空间选择。
- **架构性差异（唯一设计偏差）**：无状态——凭据随请求带入、变更经 `authPatch` 带回；wenxi 存在 vault secret 里的设备标识改为放在凭据字段；临时转存目录名前缀统一为 `DsPlayer临时转存`。
- **蓝奏页面解析**用正则等价实现 wenxi 的 DOM 解析，未见过的模板结构会报「页面格式已变化」。
- **构建期常量**：PikPak 网页客户端的盐表与时间戳、百度 SAPI 的 sign_key 等照抄 wenxi，官方前端升级后需回 wenxi 取新档。
- **未实测项**：115 的 m115 RSA 分支只有黄金向量（真实 RSA 编码需线上确认）；真实账号的登录 → 播放端到端未验收。

## 维护：与 wenxi 同步

1. `git -C <wenxi> fetch`，看 `git log <上次同步 commit>..HEAD -- lib/data lib/domain lib/core`
2. 按驱动文件头部 `portedFrom.files` 找到受影响的驱动
3. 逐处对照改，跑该家离线用例（`test/*_test.js`，响应样本照真实接口录制）
4. bump 该家 `meta().version` 与 `portedFrom.commit`，发服务包

## 停止条件

- 照 wenxi 移植后行为与 wenxi 实机不一致，且 30 分钟内找不到差异来源
- 需要新增 `@noble/secp256k1`（阿里设备签名）之外的运行时依赖
- 触发风控（设备验证 / 封禁提示）：停手，不换账号硬试
