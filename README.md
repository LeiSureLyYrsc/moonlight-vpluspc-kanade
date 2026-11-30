# Moonlight V+ for PC · Kanade 验证版

[English](README.en.md)

把 Moonlight 装在**你面前用来看画面、操作键鼠或手柄的设备**上。运行游戏或桌面的另一台电脑是**主机**，需要在那台电脑上启动 Sunshine。两台设备在同一局域网时，直接配对即可，不需要 Kanade 账号，也不用在客户端搭建代理或服务器。

## 在同一局域网连接 Sunshine

1. 在主机上启动 [Sunshine](https://github.com/LizardByte/Sunshine) 或 [Foundation Sunshine](https://github.com/qiin2333/Sunshine)，并确认能登录它的管理页面。
2. 让客户端和主机连到同一个家庭网络。在 Moonlight 的电脑列表中选择主机；如果没看到，点添加电脑，填写**主机的局域网 IP 地址**，例如 `192.168.1.20`。
3. 首次连接时，**PIN 显示在 Moonlight，输入位置在 Sunshine**。回到主机，打开 Sunshine 管理页面（默认是 `https://localhost:47990`），登录后在 **PIN** 页面输入客户端显示的数字并确认。
4. 回到 Moonlight，选择主机提供的桌面或游戏开始串流。只想在家使用的话，到这里就完成了。

## 下载带 Kanade 的 Windows 客户端

本仓库基于 [Moonlight V+ for PC](https://github.com/qiin2333/moonlight-qt)，后者源自 [Moonlight Qt](https://github.com/moonlight-stream/moonlight-qt)。要试用下文的「在线设备」，请用**本仓库的 Windows x64 验证构建**，不要把上游 Releases 当作 Kanade 下载页。

1. 登录 GitHub，打开 [Moonlight 客户端 · Windows x64 便携包](https://github.com/LeiSureLyYrsc/moonlight-vpluspc-kanade/actions/workflows/kanade-validation.yml?query=branch%3Amaster)，选择 `master` 上成功完成的一次构建。只改说明文档不生成新包，选最近一次成功的代码构建即可；其他平台见[构建入口说明](.github/workflows/README.md)。
2. 在该次构建的 **Artifacts** 下下载名称以 `moonlight-vplus-kanade-windows-x64-` 开头的文件。若文件已过期，请找仍有可下载文件的成功记录。
3. 解压下载文件，再把里面的 `Moonlight-VPlus-Portable-x64-*.zip` 解压到一个新文件夹，运行 `Moonlight.exe`。这是未签名的测试便携版，不要覆盖日常使用的客户端。

## 通过 Kanade 添加在线设备

**Kanade 服务地址不是 Sunshine 主机地址。** 在「在线设备」中填写服务管理员提供的 Kanade 地址，例如 `https://kanade.example.org`（仅示例）。填写协议、域名和非默认端口（如有），不要附加网页路径。服务可以在另一台远程服务器上；使用客户端不要求在本机部署 Kanade。

- **登录 Moonlight**：在「在线设备」中开始登录，打开系统浏览器，在 Kanade 中核对 Moonlight 显示的授权码并批准。无需在 Moonlight 中输入 Kanade 账号密码。
- **设备授权**：登录后按页面提示添加 Sunshine 主机。这表示此客户端获准通过该服务访问相应设备；列表里出现主机，不代表已经能播放画面。
- **退出登录**：会在 Kanade 中吊销此 Moonlight 安装的凭据。服务不可用时，可以选择只忘记本地身份；这个操作不会在 Kanade 中吊销设备。
- **Sunshine 原生配对**：授权不会替 Sunshine 信任这个客户端。如果在线测试流程提示原生配对，请把 Moonlight 显示的原生 PIN 输入该主机的 **Sunshine 管理页面**，不要把它当作 Kanade 的设备授权码。
- **在线串流仅供验证**：「在线设备」启动串流需要配套的 Windows 双机测试环境；不是登录后即可使用的公网串流服务。想参与测试，请按 [Windows 双机验证说明](docs/kanade-windows-validation.md) 准备环境。普通局域网串流成功，并不能证明这条在线路径可用。

## 开发、许可与致谢

- 构建与维护：[英文 README 中的构建说明](README.en.md)、[Windows 验证工作流](.github/workflows/kanade-validation.yml)、[架构说明](docs/architecture.md)、[贡献指南](CONTRIBUTING.md)。验证版的依赖、补丁和打包步骤以该分支的验证工作流为准。
- 常用参考：[Moonlight 使用文档](https://github.com/moonlight-stream/moonlight-docs/wiki)、[Moonlight 官网及其他平台客户端](https://moonlight-stream.org)。
- 本项目遵循 [GPLv3 许可证](LICENSE)。感谢 Moonlight、Moonlight V+、Sunshine、Foundation Sunshine 及相关开源依赖的维护者。
