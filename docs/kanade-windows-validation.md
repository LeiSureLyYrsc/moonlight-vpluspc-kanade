# Kanade 实验客户端：Windows x64 双机验收补充

Windows x64 MSVC 产品构建：`KANADE_TRANSPORT_DIR` 指向从公开 Kanade 源码构建或经审核取得的 `kanade_transport.h` 和 `kanade_transport.lib`（DLL 导入库）；`KANADE_TRANSPORT_REVISION` 是对应的上游提交（40 位小写十六进制）。将匹配的 `kanade_transport.dll` 打包在 `Moonlight.exe` 同目录；运行时无需设置这些环境变量。显式 `CONFIG+=kanade_transport_disabled` 会关闭托管串流，不影响 LAN。

解压便携包后，在不含开发工具路径的环境运行 `(Start-Process -FilePath .\Moonlight.exe -ArgumentList '--kanade-transport-self-test' -Wait -PassThru).ExitCode`。返回 0 表示产品进程已加载 ABI 1，并完成两轮空闲打开、轮询和同步关闭；未链接或 ABI 不兼容返回 2，打开失败返回 3，轮询未返回空闲状态返回 4。DLL 缺失等加载器错误在程序进入自检前失败。该检查不读清单、不写身份、不绑定端口，不替代双机串流验收。

本页适用于 `rem-2-validation`，不是验收结果。普通 LAN、手动添加环回地址和从 **在线设备** 启动是三条不同的路径；前两条成功不能证明第三条可用。主验收单在工作区 `Kanade/docs/m2a-windows-acceptance.md`。

1. 选两台获准使用的测试机；记录两端角色、版本、Actions run、`kanade-validation.json` 中的源码与制品 SHA-256，以及两端侧车的版本。只在隔离的测试配置上做证书变更，不需要替换现役托盘或重启 Foundation。
2. **LAN 对照**：开启 Moonlight 的麦克风偏好，手动添加主机的实际 LAN 地址，确认原生 PIN、画面、音频和输入。保留同一主机的历史 LAN 地址。记下偏好值，不要为了让下一步通过而关闭麦克风。
3. **托管路径**：将管理员生成的 `kanade-runtime.json` 放在 Moonlight 本地用户数据目录（便携版默认为程序所在目录），或从“在线设备”选择清单目录。`--kanade-lab-config` 可显式指定清单并覆盖已保存目录。Moonlight 进程内使用随包提供的 `kanade_transport.dll`，不需要辅助程序或清单文件哈希；旧 `sidecar` 字段仅为格式兼容，可省略，程序不会访问其指向的文件。便携包不含设备专用清单。主机也必须运行已配置的 Kanade 数据面；注册、在线状态和授权不能代替数据路径就绪。首轮使用 H.264、SDR、默认包长（1392）；显式 1024 是独立的拒绝用例。确认游戏音频与输入正常，但麦克风未被请求、UDP 48001 未加入映射。
4. **跨续租观察**：从起流持续到至少两次服务端确认续租，记录相对时刻、映射和媒体是否持续工作。撤销测试授权后记录停止时刻和实际目的地址；旧操作不得改连历史 LAN 地址。另做已建会话失去续租、到期停止的场景，不将到期和主动撤销混记。测试记录不含 PIN、令牌、私钥或原始请求内容。
5. **回到 LAN**：同一 Foundation 进程上显式发起普通 LAN 连接，确认原麦克风偏好、音视频和输入未退化。证书再连、端口冲突、MTU、撤销后旁路及 A/B/A 的完整检查仍按主验收单记录。本页不覆盖公网、ICE 或 TURN。

**不使用手动清单的 HTTP 验收：**在两台可信测试机上，分别从 Sunshine 的在线模式和 Moonlight 的账号概览明确确认同一 Kanade HTTP 地址，包括端口。Moonlight 在当前登录中会信任该地址在已授权会话内返回的设备公钥，不再要求逐台核对指纹。从计算机主页和「在线模式 → 设备列表」分别点击连接，验证应用列表、画面、音频和输入。取消确认、换端口或遇到 HTTPS 证书错误时，都不应向未经确认的 HTTP 服务发请求。

推荐使用 HTTPS。HTTP 模式下，音视频仍通过直接加密通道传输，但能篡改控制连接的人可能替换对端公钥，也可能读取账号令牌。确认地址表示信任这条控制网络，不表示它已加密。
