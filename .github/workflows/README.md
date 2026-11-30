# Moonlight 客户端：该选哪个构建？

| 我想做什么 | 打开哪个工作流 |
|---|---|
| 在 Windows 电脑上测试 Kanade 在线串流客户端 | [Windows x64 便携包](kanade-validation.yml)。这是日常入口。选一条成功的记录，在 **Artifacts** 下载 `moonlight-vplus-kanade-windows-x64-…`。这是客户端，不是 Kanade 服务端或 Sunshine 主机。 |
| 验证 Windows、macOS、Linux 和 Steam Link，或准备正式发行 | [全平台构建与发布](build.yml)。日常向 `master` 推送不再触发这套重任务；需要时可手动运行。普通手动构建不会发布 Release。 |
| 单独更新翻译文件 | [翻译资源](build-translate.yml)。只改 README 不需要重新安装 Qt 编译翻译。 |

Windows 便携包仍会核对底层依赖版本和补丁，执行身份验证、HTTPS、原生配对相关回归、QML 与中文界面检查，并附带 `kanade-validation.json`。校验清单用来确认编译的是哪次提交、下载的是哪个程序；它不能代替[两台电脑的实际串流验收](../../docs/kanade-windows-validation.md)。

工作流文件名没有改：已有脚本可以继续用 `gh workflow run kanade-validation.yml --ref master`。下载和首次连接步骤见[中文首页](../../README.md)。

**编译缓存试跑：** 日常 Windows 便携包固定用仓库内的 `jom.exe -j2`。手动运行时可勾选 `compiler_cache`（或加 `-f compiler_cache=true`），在同一套测试和打包流程下试用 MSVC `sccache`。首次运行填充缓存，第二次对同一提交运行才适合测热缓存；比较运行摘要的命中数、日志中 `Kanade compile/link` 起止时间，以及整个打包步骤耗时。只缓存编译对象，主线成功构建才保存；EXE、PDB、安装包和设备身份均不作为缓存恢复。实验不改变签名发布流程，关闭选项即恢复普通构建。
