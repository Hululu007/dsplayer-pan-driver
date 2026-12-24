# 驱动接口契约（施工必读）

本文件是 `dsplayer-pan-driver` 里**每一家网盘驱动**与服务层之间的唯一契约。新增 / 修改驱动前先读完。参考实现：`lib/drivers/quark.js`（协议在 `quark_uc.js`）。

## 一、铁律

1. **逐段照 wenxi 移植，不自行发明协议**。请求地址、方法、请求头（含 UA 来源）、参数、签名 / 加密步骤、成功判据、重试与退避节奏、错误文案，全部以 wenxi 源码为准。wenxi 在 `E:\gitwork\wenxi`（z7786/wenxi，commit `97d6a05`）。每家对应哪些源文件见任务书 `E:\gitwork\DsPlayerOpen\docs\lab\PAN-DRIVER-SERVICE-TASK.md` §三。
2. **凭据字段名沿用 wenxi**（`primary` / `accessToken` / `refreshToken` / `expiresAt` / `userId` / `deviceId` / `authType` / `username` / `password` …），不改名、不增减语义。wenxi 存在 vault secret 里的设备标识（如 xunlei 的 device_id / peer_id / device_sign、pan123 的 login_uuid、aliyun 的 devicePrivateKey）同样放进凭据字段，键名用 wenxi 的字段名（secret 键名去掉 `<平台>.` 前缀后驼峰化，如 `pan123.login_uuid` → `loginUuid`）。
3. **服务无状态、不落盘凭据**。每次请求由壳带入 `auth`，驱动在操作中就地更新凭据，结束时把变化的字段放进 `authPatch` 返回。
4. **不碰别人的文件**：驱动各自新建 `lib/drivers/<id>.js`（可拆多个同前缀文件）与 `test/<id>_test.js`。公共模块（`lib/core/*`）、`server.js`、`lib/drivers/index.js` 由集成人维护——需要改动时在交付说明里列出，不要自己改。
5. 不新增运行时依赖。唯一例外是 `@noble/secp256k1`（阿里设备签名，已经装好，经 `lib/core/crypto.js` 的 `secp256k1Sign` 使用）。
6. 所有用户可见文案用中文，照抄 wenxi 的文案。

## 二、可用的公共模块（`lib/core/`）

| 模块 | 内容 | wenxi 来源 |
|---|---|
| `http.js` | `request / get / postJson / postForm / peek`，返回 `HttpResult{status, body, headers, successful, json, header(), setCookies()}`；默认跟随 5 跳重定向、UTF-8 文本、`Accept-Encoding: identity` | `lib/data/http.dart` |
| `errors.js` | `AppError(message, {code, retryable})`、`LoginRequired`、`NeedWeb(web, message)`、`CheckLimited`、`requireThat(cond, msg)` | `json.dart` 的 AppException、`auth.dart` |
| `json.js` | `jStr / jInt / tryInt / jBool / jObj / jList / objects / ifEmpty / query / form / newId / sleep` | `lib/core/json.dart` |
| `cookie_jar.js` | `LoginCookieJar(allowedDomains, clock)`，单次登录的隔离 cookie 罐 | `lib/data/login_cookies.dart` |
| `credentials.js` | `cookiePairs / mergeCookies` | `lib/domain/auth.dart` |
| `crypto.js` | `aesCbc / aesEcb / md5 / sha1 / sha256 / hmacSha1 / rsaEncrypt / rsaEncryptRaw / rsaEncryptTianyi / rc4 / crc32 / secp256k1Sign / random` | `crypto_box.dart`、`login_crypto.dart` 及各家散落算法 |
| `web_tokens.js` | `fields(platform, raw) / decode / validToken / jwtExpiry / epochMilliseconds / plausible` | `lib/domain/web_tokens.dart` |
| `token_session.js` | `TokenSessions(platform).open / expired / fresh / update / refreshedFields`、`checkedCloudUrl / cloudChecksum / cloudFileName` | `lib/data/providers/token_session.dart` |
| `ua_pool.js` | `DesktopBrowserUaPool / Session`、`CloudBrowserUa.send(platform, method, url, headers, request, {credential, read})`、`ordinary / pooled / browserBlocked` | `desktop_browser_ua.dart`、`cloud_browser_ua.dart` |
| `probe.js` | `ProbeHttp`（6s 超时、128KB 上限、不跟随重定向、429 → 限频）、`STATE`、`failure / error / files / flag / message`、`withBudget(fn)`（16s 总预算，异常一律 `uncertain`） | `lib/data/resource_link_probe.dart` |
| `retry.js` | `ReadRetryScope`、`guarded`、`withoutRetries` | `lib/data/http_retry.dart` |
| `links.js` | `firstUrl / passcodeFromUrl / passcodeFromText / parts / pathId / queryId` | `lib/domain/links.dart` |
| `html.js` | `unescapeDisplayName` | `html_entities.dart` |
| `flows.js` | 登录 flow 存储（服务层用） | — |
| `cleanup.js` | `CleanupRegistry`（服务层用） | `DownloadCleanup` |

**哪些家走 UA 池**（`ua_pool.supports`）：除百度、夸克、feijipan 外都走——请求头里「普通浏览器 UA」（`ordinary()` 命中）才替换成池里的身份，各家客户端 UA 不动。wenxi 里用 `browser(xxx)` 包装的连接器（uc / pan123 / xunlei / c139 / aliyun / pikpak / ctfile / wopan / ilanzou …）都要经 `CloudBrowserUa.send` 发请求。

## 三、驱动类必须实现的方法

```js
class XDriver {
  constructor(deps)            // deps = {now, stageCleanup, runCleanup}，原样传给基类或自己留着
  meta()                       // {id, label, version, loginModes[], supportsShare, shareRequiresAccount,
                               //  downloadRequiresAccount, probeable, portedFrom:{repo, commit, files[]}}
  webLogin()                   // 网页登录目标（见 §四.3），没有网页登录就不实现
  normalize(raw)               // 用户直填的凭据原文 → 可用的 primary；不合格抛 AppError（照 wenxi hint 文案）
  plausible(raw)               // 直填凭据是否像样（对应 LoginCredentials.plausible 的该家分支）
  shareId(url)                 // 分享链接 → 分享 ID；不是该家分享链接返回 null
  async loginStart({mode, input, data})   // 返回 step（§四）
  async loginPoll({input, data})          // 返回 step
  async probe({auth})          // → {ok:true, account:{name, used?, total?}, authPatch}
                               // 登录失效抛 LoginRequired（服务层转 401）
  async check({item:{url, password}})     // → 'ok'|'bad'|'locked'|'uncertain'|'unsupported'，匿名，绝不带账号凭据
  async shareResolve({url, password, auth})   // → {share, files, authPatch}
  async shareList({share, parent, auth})       // → {files, authPatch}
  async shareFileUrl({share, file, auth, forPlayback})  // → 取链结果（§五）
  async personalList({parent, auth})            // 个人盘根目录起列目录 → {files, authPatch}
  async personalFileUrl({file, auth, forPlayback})  // 个人盘文件取链 → 取链结果
  async runCleanup(args)                        // 可选：该家专用的临时目录清理（§六）
}
```

- 不支持分享解析的家（蓝奏优享、微云）：`meta().supportsShare=false`，`shareResolve / shareList / shareFileUrl` 抛 `AppError('<家>不支持分享链接解析', {code:'unsupported_share'})`，`check` 返回 `'unsupported'`。
- 没有 wenxi 探针的家（蓝奏、城通、小飞机、PikPak、优享、微云）：`meta().probeable=false`，`check` 返回 `'unsupported'`。
- `auth` 可能为 `null`（游客）。`auth` 是凭据字段的普通对象。
- 归一化文件项：`{id, name, displayName|null, size, isDirectory, parentId, token, modifiedAt, thumbnailUrl, hashType|null, hashValue|null}`。`token` 原样透传给 `shareFileUrl`，壳不解析；接口后续调用需要的任何中间值（pass_code_token、share_fid_token、randsk…）都放进 `share` / `file` 对象里由壳原样带回。
- `share` 对象 = wenxi 的 BrowseSession：`{mode:'share'|'personal', title, rootId, metadata:{…}, sourceLink:{url, shareId, passcode}}`。壳把它当不透明数据。

## 四、登录

### 1. step 形态

| kind | 字段 | 壳的动作 |
|---|---|---|
| `web` | `message, web:{…}` | 服务层转 **HTTP 409 `need_web`**，壳开 WebView 采集，结果放 `input.webResult` 回传 `login/poll` |
| `qrcode` | `content`（要编码进二维码的字符串）, `expiresAt`, `pollMs`, 可选 `pending:true` | 壳渲染二维码并轮询 |
| `sms` | `mobile`（打码）, `expiresAt` | 壳收验证码，放 `input.code` 回传 |
| `captcha` | `image`（http 地址或 data URL）, `message`, `expiresAt?` | 壳展示图片让用户输入，放 `input.captcha` 回传 |
| `password` | `message?` | 壳收账号密码，放 `input.username / input.password` 回传 |
| `done` | `credentials, account` | 壳保存凭据，flow 结束 |

非 `web` / `done` 的 step 服务层原样透传并带上 `flowId`。

### 2. `data`

`loginStart / loginPoll` 共享的可变对象，由服务层按 `flowId` 存内存（10 分钟）。每次登录的 `LoginCookieJar`、中间凭证、状态机进度都放这里。**不要**把进行中的凭据写到别处。`loginStart` 里记得 `data.mode = mode`。

`mode` 取值与 wenxi 的登录入口一致：`web`（网页登录）、`cookie` / `token`（直填，原文在 `input.raw`）、`password`（账号密码）、`sms`、`qrcode`。账号密码登录若中途要短信二次验证 / 验证码，照常返回 `sms` / `captcha` / `web` step。

`input.device`（可选）= 壳提供的设备环境 `{model, os, brand, …}`，仅用于 wenxi 里取自平台通道的机型 / 系统信息（百度 SAPI 的 UA、夸克移动路线）。拿不到时用 wenxi 在 Windows 上的回落值。

### 3. `web` 描述（`need_web.web`）

```js
{
  url,                      // 打开的页面
  allowedHosts: ['uop.quark.cn'],
  capture: 'cookie' | 'localStorage' | 'script' | 'manual',
  cookieDomains: ['https://pan.quark.cn'],     // capture=cookie 时要读的域
  storageOrigins: ['https://mypikpak.com'],    // capture=localStorage 时要读的源
  storageKeys: ['credentials_YUMx5nI8ZU8Ap8pm'],// 要读的键
  script: '…',              // capture=script 时壳周期性执行的 JS，返回非空字符串即采集完成
  scriptIntervalMs: 500,
  userAgent,                // WebView UA（照 wenxi WebLoginTarget.userAgent）
  desktopMode: true,        // 是否桌面模式
  clearCookieDomains: [],   // 打开前要清的域
  readyWhen: {type:'cookie_has', names:['__pus','__puus']}  // 可选：壳轮询到即结束
}
```

补充约定（集成时定）：

- `readyWhen.type === 'cookie_has'` 是**全集语义**：`names` 里的 Cookie 全部出现才算就绪。某家只列一个名字（如天翼的 `COOKIE_LOGIN_USER`）是因为另一个名字是可选形态，壳应在该名字出现时允许用户手动点完成。
- 城通的图片验证码 step 额外带 `imageHeaders`：壳拉取 `image` 时必须带上这些头（含登录会话 Cookie）。
- 天翼的 web 描述带 `capture:'script'` 时 `url` 可能是服务生成的 `data:text/html` 验证页（滑块 / 点选手势采集），壳照常加载即可。
- `pageScript`（可选）：`capture` 非 `script` 时壳随轮询周期执行的页面辅助 JS（不采集返回值）。百度网页登录用它把官方登录弹窗压回手机可视区。
- `wideViewport: false`（可选，默认 true）：`desktopMode` 页面在手机上若内容比屏幕宽，壳会按内容宽度重载并缩到一屏（可双指缩放）。窄屏下本就自适应良好的页面（百度）置 false 关闭。
- `capture:'localStorage'`：`storageKeys` 全部有值即自动完成（同 `readyWhen` 全集语义）。
- 短信 step 可带 `resend: true` 声明支持重发：壳给出「重新发送」入口，回传 `input.resend === true`。
- **多步骤登录复用同一采集页**（百度短信 / 扫码）：`capture:'script'` 的观察步骤每轮都返回非空快照，壳不能「非空即关页重开」——同一 `flowId` 的连续 web 步骤须复用同一个 WebView（脚本结果与上次相同则不上报），流程结束才关页；`webResult` 放在 `input.webResult`。
- 非 `login/*` 的接口也可能返回 409 `need_web`（如 `/pan/share/resolve` 遇到城通托管验证），此时 `web.flowId` 不存在，壳把采集结果放 `webResult` 重发**原请求**。

### 4. `webResult`（壳回传，放在 `input.webResult`）

```js
{
  cookies: 'a=1; b=2',                          // capture=cookie：allowedHosts / cookieDomains 下的 Cookie 串
  storage: {credentials_YUMx5nI8ZU8Ap8pm: '…'}, // capture=localStorage
  value: '…',                                   // capture=script：脚本返回的字符串
  url: 'https://…',                             // 采集结束时的页面地址
  requestHeaders: {…}                           // 截获的请求头（天翼 Browser-Id、微云 requestHeader）
}
```

驱动从 `webResult` 取数后，自己完成 wenxi 里 `fields()` / `candidate()` 那一步的归一与校验，再 `authenticate` 确认，最后返回 `done`。`webResult` 缺失或不合格时：返回 `web` step 让壳重采，或抛带 wenxi 文案的 `AppError`。

## 五、取链结果（`shareFileUrl` / `personalFileUrl` 的返回）

```js
{
  url,                 // 直链
  headers,             // 播放 / 下载时必须带的请求头（UA / Cookie / Referer，照 wenxi DownloadSpec.headers）
  fileName, expectedSize|null, checksumType|null, checksumValue|null,
  guestDownload: bool, // 是否走的游客路线
  expiresAt: null | 毫秒时间戳,   // wenxi 有明确有效期才填
  cleanupToken: string|null,     // 转存了临时目录时必填（§六）
  authPatch
}
```

转存临时目录的流程照 wenxi：建目录 → **先登记清理** → 转存 → 轮询 → 取链；任何一步失败立即执行清理再抛错；成功时把 `cleanupToken` 放进结果，由壳在用完后调 `POST /pan/cleanup`。

## 六、临时目录清理

`deps.stageCleanup(cleanup)` 登记一条清理并返回 token；`deps.runCleanup(cleanup)` 立即执行一条已登记的清理。`cleanup` 必须是**可 JSON 序列化的纯数据**（会落盘到 `pending-cleanup.json`）。两种形态：

```js
// A. 通用：一条 HTTP 请求即可删除（夸克/UC 用）
{ method:'POST', url, body: '…字符串…', headers:{…}, contentType:'application/json; charset=utf-8' }
// B. 该家专用：需要签名 / 多步 / 异步任务
{ drive:'aliyun', args:{ driveId, fileId, … } }   // 登记时经 stageCleanup 存下；执行时服务层调
                                                   // drivers[drive].runCleanup(args)
```

B 形态的 `args` 里要带上执行删除所需的凭据快照（或让 `runCleanup` 自己签名）——wenxi 的 DownloadCleanup 也是把请求头固化在清理记录里的，口径一致。

## 七、测试（必须写）

- 文件：`test/<id>_test.js`，`node:test` + `node:assert/strict`，用 `test/helpers.js` 的 `installFake(routes)` 替换传输层（同时覆盖 `request / get / postJson / postForm / peek`），**不触网**。
- 响应样本照真实接口的形态写（字段名、嵌套、状态码照 wenxi 代码里读取的方式反推），每个样本旁注明对应的 wenxi `file:line`。
- 至少覆盖：每种登录方式的完整状态机（含失败分支：验证码错、过期、被拒）、凭据刷新 / 续期与失效判定、分享解析（请求体与关键请求头逐字段断言）、转存 → 取链全流程（断言调用顺序与关键参数）、失败时清理临时目录、`check` 的状态映射。
- 跑：`npm test`（全部文件一起跑，必须 0 fail）。

## 八、交付说明里要写清的

1. 移植了 wenxi 的哪些文件、哪些行；**有意没移植**的部分及原因（上传、建分享、移动端专属路线等）。
2. 与 wenxi 的出入（无状态化改造之外的行为差异）——没有就写「无」。
3. 需要集成人处理的：`index.js` 的 `canonical` 别名、`server.js` 的改动、公共模块需要补的函数。
4. 没把握的地方（读不懂的 wenxi 分支、拿不到的构建期密钥）。
