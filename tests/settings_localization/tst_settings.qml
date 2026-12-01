import QtQuick
import QtTest
import "../../app/gui/settings"

TestCase {
    name: "SettingsLocalization"
    width: 760
    height: 640
    when: windowShown

    FontLoader { source: "../../app/res/fonts/Manrope-Regular.ttf" }
    FontLoader { source: "../../app/res/fonts/Manrope-ExtraBold.ttf" }

    Component {
        id: toggleComponent
        ToggleRow { title: "ABR"; description: "Adjust video bitrate"; checked: true }
    }

    function test_toggleAccessibleWithoutInitializationWriteback() {
        var row = createTemporaryObject(toggleComponent, this, { width: 740 })
        verify(row)
        var control = row.controlContent[0]
        compare(control.Accessible.name, row.title)
        compare(control.Accessible.description, row.description)
        compare(control.checked, true)
        var emissions = 0
        row.toggled.connect(function() { emissions++ })
        row.checked = false
        compare(control.checked, false)
        compare(emissions, 0)
    }

    Component {
        id: railComponent
        CategoryRail {
            height: 600
            categories: [
                { key: "basic", title: qsTranslate("SettingsView", "Streaming"), icon: "" },
                { key: "advanced", title: qsTranslate("SettingsView", "Compatibility and diagnostics"), icon: "" },
                { key: "ui", title: qsTranslate("SettingsView", "Interface"), icon: "" },
                { key: "gamepad", title: "Gamepad Settings", icon: "" },
                { key: "peripherals", title: "Peripherals Settings", icon: "" },
                { key: "software", title: "Software Settings", icon: "" },
                { key: "ecosystem", title: "AlkaidLab Ecosystem", icon: "" }
            ]
        }
    }

    function test_compiledChinese() {
        compare(qsTranslate("KanadeDevices", "Online devices"), "在线设备")
        var endpoint = "http://example.test:8080"
        compare(qsTranslate("KanadeDevices", "Use unencrypted HTTP for sign-in and automatic online connections?\n\n%1\n\nSomeone on the network could read your sign-in or session token and replace the device public keys or other device information returned by Kanade. Stream media is still encrypted.\n\nUse HTTPS if possible.").arg(endpoint),
                "要使用未加密的 HTTP 登录并自动进行在线连接吗？\n\n" + endpoint + "\n\n网络中的其他人可能会读取你的登录令牌或会话令牌，并替换 Kanade 返回的设备公钥或其他设备信息。串流媒体仍然加密。\n\n请尽量使用 HTTPS。")
        compare(qsTranslate("KanadeDevices", "Online sessions do not send microphone audio. Your LAN microphone setting stays unchanged."),
                "在线会话不传输麦克风声音，不影响局域网的麦克风设置。")
        compare(qsTranslate("SettingsView", "Settings"), "设置")
        compare(qsTranslate("SettingsView", "Software Settings"), "软件设置")
        compare(qsTranslate("SettingsView", "Interface"), "界面")
        compare(qsTranslate("LegacySettingsPage", "Language"), "语言")
        compare(qsTranslate("AboutSettingsPage", "About"), "关于")
        verify(qsTranslate("OverlayMenuPanel", "Connected — select to release") !== "Connected — select to release")
        verify(qsTranslate("StylusReplayTest", "Stylus replay stopped.") !== "Stylus replay stopped.")
        checkOnlineTransportChinese()
    }

    function checkOnlineTransportChinese() {
        compare(qsTranslate("KanadeDevices", "Account overview"), "账号概览")
        compare(qsTranslate("KanadeDevices", "Add device"), "添加设备")
        compare(qsTranslate("KanadeDevices", "Device list"), "设备列表")
        compare(qsTranslate("KanadeConnectButton", "Connect"), "连接")
        compare(qsTranslate("KanadeConnectionDialog", "Sign in again and explicitly confirm this exact HTTP address before connecting."),
                "请重新登录，并在连接前确认使用这个 HTTP 地址。")
        compare(qsTranslate("KanadeConnectionDialog", "Sunshine did not publish its online address in time. Check that Sunshine and online mode are running on the host, then try again."),
                "Sunshine 未能及时发布在线地址。请确认主机上的 Sunshine 和在线模式正在运行，然后重试。")
        compare(qsTranslate("KanadeConnectionDialog", "Moonlight could not verify the host’s online address. Update Moonlight and Sunshine, then try again."),
                "Moonlight 无法验证主机的在线地址。请更新 Moonlight 和 Sunshine 后重试。")
        compare(qsTranslate("KanadeConnectionDialog", "Moonlight could not find a route to the host. Put both devices on the same LAN or on a reachable private overlay network, then try again."),
                "Moonlight 找不到到达主机的路由。请让两台设备加入同一局域网，或加入彼此可达的私有虚拟网络，然后重试。")
        compare(qsTranslate("KanadeConnectionDialog", "The online transport is missing. Repair this Moonlight installation and try again."),
                "缺少在线传输组件。请修复 Moonlight 安装后重试。")
    }

    function test_titlesFit_data() {
        return [
            { tag: "narrow-rail", railWidth: 168, compact: false },
            { tag: "standard-rail", railWidth: 200, compact: false },
            { tag: "horizontal-tabs", railWidth: 740, compact: true }
        ]
    }

    function test_titlesFit(data) {
        var rail = createTemporaryObject(railComponent, this, {
            width: data.railWidth, compact: data.compact,
            height: data.compact ? 46 : 600
        })
        verify(rail)
        var list = rail.children[0]
        for (var i = 0; i < rail.categories.length; ++i) {
            rail.currentCategory = rail.categories[i].key
            rail.ensureCurrentVisible()
            tryVerify(function() { return list.itemAtIndex(i) !== null })
            wait(50)
            var row = list.itemAtIndex(i)
            compare(row.Accessible.name, rail.categories[i].title)
            var label = row.contentItem.children[1]
            verify(!label.truncated, label.text + " is truncated")
            verify(label.contentWidth <= label.width + 1, label.text + " overflows horizontally")
            verify(label.height <= row.availableHeight + 1, label.text + " overflows vertically")
            verify(label.x + label.width <= row.contentItem.width + 1)
        }
    }
}
