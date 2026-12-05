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

此前将“三个登记名额”等同于“只能有三个运行监听”的说法证据不足。登记、bind 成功、外部新连接可达和已有连接继续传输是不同状态；用户反馈删除登记后旧连接仍可用，不能据此推出进程重启后也仍可绑定和连接。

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
