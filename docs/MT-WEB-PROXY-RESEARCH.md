# 2026-12-05：Serv00 网站入口与 Telegram WEB 代理

结论：支持新版 WEB 代理的 Telegram 客户端可以通过网站 HTTPS 入口承载 MTProto。无需把 Telegram 的原生代理 TCP 流直接交给 Passenger。需要实现匹配客户端协议的网页桥接服务；仅复制 MTProxy 程序到网站目录仍不足以工作。

## 核对的源码

- Telegram Desktop `v7.5.1`：GitHub Release 发布时间为 2026-12-04T14:58:44Z，非预发布。`Telegram/SourceFiles/mtproto/connection_tcp.cpp` 根据 `ProxyData::Type::Web` 创建 `WebProxySocket`。设计文档记录了 `tg://webproxy` 和 `https://t.me/webproxy`，以及内嵌网页桥接；普通 `tg://proxy` 不会选择这个分支。
- Android 官方仓库提交 `7606ec2c479e52973bb7f6bee76ce30dfa925370`，日期 2026-12-04，版本文件为 `13.4.4` / `7407`。`utils/proxy/ProxySettings.java` 接受 WEB 类型及 webproxy 链接；`WebProxyTransport.java` 使用 HTTPS 网页桥接。此处验证了源码，未运行用户安装的 APK，不据此承诺旧版或第三方分支兼容。
- Desktop 设计要求同源网页桥接，以及 `/api/v1/session`、`/api/v1/up`、`/api/v1/down` 等端点；v1 HTTPS 长轮询可用，不必以公网 WebSocket 作为前提。网页传输的是复用后的 MTProto 帧，服务端需实现相应会话、认证、流量限制和关闭语义。
- WEB 配置支持普通 16 字节密钥及 `dd`，拒绝 `ee` TLS 模拟密钥。外层已是真实网站 HTTPS；不能简单沿用任意旧 MTProxy 密钥或伪造分享参数。

## Serv00 的适配判断

官方文档说明 nodejs 网站使用 `public_nodejs/app.js`，Passenger 接管 listen() 并创建内部套接字，无需为该网站再登记公网端口。可为 WEB 代理新增独立网站子域名，保留现有 PHP 管理与订阅网站；两者的网站 HTTPS 证书申请/续期都要继续使用平台流程。

建议的服务结构：Telegram WEB 客户端 → 网站 HTTPS → Node.js 会话/桥接 → 固定的 MTProxy 后端。Node.js 不能只是启动后端，还需实现上述网页及 HTTP 端点。后端如果使用本机 TCP，需要另外验证平台是否允许对应的内部绑定；也可研究直接集成协议或固定外部后端。本文没有测试未登记端口、删除端口登记或额外公网监听。

Node.js 网站的进程数由平台管理；桥接的内存会话需要单进程或共享状态。平台文档说明无请求 24 小时会关闭应用，下一次访问再启动，故不应把服务恢复能力仅依赖网站进程。新方案仍需正确处理连接断开、会话恢复和后台生命周期。

用户已进一步说明其平台观测：应用启动/绑定时必须处于端口已登记状态，启动后删除登记不收回运行中的监听。因此任何使用本机监听的设计都应把“启动或恢复前确认登记”作为前置条件，不能在删除登记后直接重启。此生命周期是用户提供的实机经验，本轮没有执行端口登记删除实验，也没有改变现有端口管理代码。

## 具体实现组成

1. 新建独立 Node.js 网站和 HTTPS 域名，程序入口为 `public_nodejs/app.js`。首页可以继续是宣传页；有效桥接能力值才返回与 Telegram 客户端协议匹配的内联网页。服务端密钥、会话账本和恢复材料放在公开静态目录之外，不把 MTProxy secret 写进 HTML 或 JavaScript。
2. 按客户端约定，用域名、可选路径及 secret 派生桥接能力值，验证通过后提供会话端点。原生客户端保存 secret，网页只获得受限桥接接口和会话凭据。路径本身不是身份凭据。
3. `POST /api/v1/session` 建会话，`POST /api/v1/up` 承载客户端数据，`POST /api/v1/down` 长轮询返回数据；`DELETE /api/v1/session` 清理连接。实现序号、确认、重传去重与过期时间，避免 HTTP 重试把同一段数据写进后端两遍。WebSocket 可以作为经过兼容测试的优化，不能省掉客户端要求的 v1 HTTPS 长轮询。
4. Node.js 解析复用帧 `type:u8 | stream_id:u24 | length:u32 | payload`，处理 HELLO/WELCOME、OPEN/DATA/CLOSE、流控 WINDOW 和保活。一个网页载体承载多个 Telegram 逻辑连接，每条连接有独立状态；限制单帧大小、缓冲区、并发流数和会话总量。
5. 后端有两个实现方向。第一种保留独立 MTProxy 程序，Node.js 只转发字节到一个固定后端；若后端在本机监听，仍受启动/绑定前登记约束。第二种将 MTProxy 握手、数据中心转发和认证直接集成到 Node.js，只建立向外连接；它从架构上不再需要本地 MTProxy 监听，但开发与协议验证工作更多，尚未完成。两种方式都不能允许客户端提交任意目标地址。
6. Node.js 会话依赖内存时，网站应限制为一个 Passenger 实例，或额外实现跨实例共享会话。应用被回收/重启后由客户端重建会话；独立 MTProxy 后端由保活管理。网站 HTTPS 证书签发/续期保留，与 TUIC/HY2 的持久自签名证书分开。

普通 MTProxy 链接仍是 `tg://proxy`；WEB 使用 `tg://webproxy`。带路径的 WEB secret 有专门编码标记，链接生成须复用客户端格式，不能只手动替换协议名称。Desktop 设计明确 WEB 不承载通话；媒体性能、长轮询开销和断线重连需要客户端实测。

## 下一步验证范围

先取得实际 Telegram 客户端版本；建立隔离测试子域名及网页桥接；测试 Desktop/Android 真正建立会话、发消息、媒体和重连；然后再决定是否集成进现有两脚本。当前仅完成源码和平台文档研究，没有部署 MTProxy 或改动 Node.js 网站类型。

## 来源

- https://docs.serv00.com/Node.js/
- https://docs.serv00.com/WWW/
- https://github.com/telegramdesktop/tdesktop/releases/tag/v7.5.1
- https://github.com/telegramdesktop/tdesktop/blob/v7.5.1/docs/web-proxy-plan.md
- https://github.com/telegramdesktop/tdesktop/blob/v7.5.1/Telegram/SourceFiles/mtproto/connection_tcp.cpp
- https://github.com/DrKLO/Telegram/blob/7606ec2c479e52973bb7f6bee76ce30dfa925370/gradle.properties
- https://github.com/DrKLO/Telegram/blob/7606ec2c479e52973bb7f6bee76ce30dfa925370/TMessagesProj/src/main/java/org/telegram/utils/proxy/ProxySettings.java
- https://github.com/DrKLO/Telegram/blob/7606ec2c479e52973bb7f6bee76ce30dfa925370/TMessagesProj/src/main/java/org/telegram/utils/proxy/WebProxyTransport.java
