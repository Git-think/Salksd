# unbound_m 构建与自动更新

选用 dolonet/mtg-multi，基线为 v1.15.0（源码提交 cd177fda4cff0b2b9619d1e27194d0069d8321a7）。构建目标为 FreeBSD amd64。

`unbound_m` 分支保存构建逻辑和产物。包名为 `unbound_m.tar.gz`，包内可执行文件为 `unbound_m`，之后部署下载时无需再改名。产物不放在 GitHub Releases。

最新通过测试的下载清单：

```text
https://raw.githubusercontent.com/Git-think/Salksd/unbound_m/build.json
```

清单中的产物地址固定到具体 Git 提交，包含 SHA-256。下载时先读取清单，再下载其中的压缩包并校验；不要把不同时刻获取的分支最新包与校验文件混用。

main 中的 `.github/workflows/update-unbound-m.yml` 每天 UTC 04:23（北京时间 12:23）检查一次上游正式 release。构建逻辑在 unbound_m 分支的 `.github/workflows/build-unbound-m.yml`。上游与构建规则均未变化时只核对已发布文件，不重复构建。可在 Actions 的 Check unbound_m upstream updates 中手动触发；force 用于重新验证当前版本。

新版本必须通过依赖校验、上游 Go 测试、FreeBSD 交叉编译和 FreeBSD 14.3 虚拟机测试。测试包括启动、删除运行文件、SIGHUP 用户重载、无效配置保留原状态、确认读取后删除临时配置、停止和恢复同一 secret。失败不会推进下载清单。

通过后先提交产物，再提交引用前一提交的下载清单。普通非强制提交保留回滚历史，不会替换或重写历史构建。构建机的临时 Actions artifact 保留七天；分支中的正式产物持续保留，二进制历史会随版本增长。

该工作流不连接 Serv00、不变更端口、不启动或更新线上核心。Telegram 实际通信、Serv00 任务额度以及启动器的端口登记切换需另行验证。原 unbound 分支的两个混淆脚本和原发布工作流不受本入口影响。

GitHub 定时任务要求入口位于默认分支。公开仓库长时间无仓库活动可能被平台停用定时任务；发现未检查更新时应查看 Actions 状态。可通过禁用此工作流停止自动构建；已发布的下载仍保留。

人工提交和推送使用 Git-think，自动构建提交使用 GitHub Actions 身份，日常本机账号保持 OnlineMo。
