// 不带版本号的 import 取当前 Qt 的最新 API（和 main.qml 一致）。
// 写成 import QtQuick 2.9 会把 CI（Qt 6.12）里较新的属性挡在门外，
// 运行期直接加载失败（#153 同类问题）。
import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Window
import QtQuick.Dialogs as PlatformDialogs

import Kanade 1.0
import SdlGamepadKeyNavigation 1.0

import "settings"
import "theme"

// Account management never owns a streaming attempt. Both entry points use
// the window's single KanadeConnectionDialog.
FocusScope {
    id: page
    enum Section { Account, AddDevice, DeviceList }
    property int section: KanadeDevices.Account
    property string runtimeFolderError: ""

    PlatformDialogs.FolderDialog {
        id: runtimeFolderDialog
        title: qsTr("Choose an online data folder")
        onAccepted: page.runtimeFolderError = KanadeController.selectRuntimeDirectory(selectedFolder)
            ? "" : qsTr("The folder could not be saved. Choose a local folder while no online session is running.")
    }

    function selectSection(index) {
        if (index !== KanadeDevices.Account && (!supported || !authenticated))
            return
        if (section !== index) {
            clearSecrets()
            section = index
            scrollArea.contentY = 0
        }
    }

    function resetAccountInputs() {
        clearSecrets()
        addMethod = "password"
        removeGrantDialog.close()
    }

    onAuthenticatedChanged: {
        resetAccountInputs()
        if (!authenticated)
            selectSection(KanadeDevices.Account)
    }

    onAccountOriginChanged: resetAccountInputs()

    objectName: qsTr("Online devices")

    readonly property bool supported: KanadeController.supported
    readonly property bool authenticated: KanadeController.authenticated
    readonly property string accountOrigin: KanadeController.origin
    readonly property string errorText: errorMessageFor(KanadeController.errorCode)

    // 等待主机批准的请求：只由控制器状态决定，不看 busy ——
    // 请求在飞的时候也必须能取消。
    readonly property bool requestPending: KanadeController.pairState === "pending"

    // 「登录请求在飞」：未登录 + 控制器忙。
    // 其余操作（刷新、添加、移除）都要求已登录，所以这个组合只会是登录，
    // 不会在退出收尾或别处冒出一颗真的能按的「取消登录」。
    readonly property bool loginInFlight: KanadeController.authorizing

    // 添加方式："password" = 设备码 + 添加密码，"confirm" = 请主机批准（需要设备码）
    property string addMethod: "password"

    // ---- 状态文案白名单 ----

    function errorMessageFor(code) {
        switch (code) {
        case "":
            return ""
        case "invalid_credentials":
            return qsTr("Incorrect login or password.")
        case "too_many_attempts":
            return qsTr("Too many attempts. Wait a moment and try again.")
        case "rate_limited":
            return qsTr("Too many requests. Wait a moment and try again.")
        case "user_disabled":
            return qsTr("This account has been disabled.")
        case "insecure_origin":
            return qsTr("This service requires a secure HTTPS address.")
        case "origin_mismatch":
            return qsTr("The service address did not match. Check it and try again.")
        // pair_unavailable 故意保持模糊：不推断是密码错、码不存在还是主机离线。
        case "pair_unavailable":
            return qsTr("This device cannot be added right now. Try again later.")
        case "network_error":
            return qsTr("The service could not be reached. Check the address and your connection.")
        case "tls_error":
            return qsTr("The service's security certificate could not be verified.")
        case "grant_not_found":
        case "grant_expired":
            return qsTr("This sign-in code is no longer valid. Start sign-in again.")
        case "grant_denied":
            return qsTr("Authorization was denied in Kanade.")
        case "proof_invalid":
            return qsTr("The service could not verify this device's authorization proof.")
        case "installation_key_in_use":
            return qsTr("This device key was already registered. Moonlight discarded the local key. Check the Kanade portal before starting sign-in again.")
        case "browser_open_failed":
            return qsTr("Could not open your browser. Try opening the authorization page again.")
        case "installation_unavailable":
            return qsTr("Kanade no longer accepts this installation. Moonlight is signed out. Start sign-in again to authorize this device.")
        case "installation_revoked":
            return qsTr("This installation was revoked in Kanade. Moonlight is signed out.")
        case "installation_removed":
            return qsTr("Signed out and removed this installation from Kanade.")
        case "installation_forgotten_local":
            return qsTr("This PC forgot the installation. It was not revoked in Kanade.")
        case "logout_unconfirmed":
            return qsTr("Kanade did not confirm sign-out. Try again, or forget the local identity without revoking it.")
        case "unauthorized":
        case "session_expired":
            return qsTr("Your session has expired. Sign in again.")
        case "not_found":
            return qsTr("This item no longer exists on the service.")
        case "conflict":
            return qsTr("The service rejected the change because it conflicts with the current state.")
        // 用户自己取消的操作不该报错。
        case "cancelled":
            return ""
        case "forbidden":
            return qsTr("The service refused this action.")
        case "invalid_request":
            return qsTr("The service rejected this request. Check the entries and try again.")
        case "protocol_error":
            return qsTr("The service sent an unexpected response. Try again later.")
        case "server_error":
            return qsTr("The service reported an error. Try again later.")
        case "identity_storage_failed":
            return qsTr("This PC could not store its installation identity safely, so online mode cannot continue.")
        default:
            return qsTr("The operation could not be completed. Try again later.")
        }
    }

    function pairStateText(state) {
        switch (state) {
        case "pending":
            return qsTr("Waiting for the host to approve this request…")
        case "approved":
            return qsTr("The host approved this request.")
        case "denied":
            return qsTr("The host declined this request.")
        case "expired":
            return qsTr("The request expired before the host answered.")
        case "cancelled":
            return qsTr("The request was cancelled.")
        default:
            // 未知状态不编造文案
            return ""
        }
    }

    // connectionState 只说明 Kanade 侧会话状态。即使是 active 也只代表
    // 「服务端还认这次会话」，数据面没接通前一律不说「可连接」。
    // 状态集合与 Kanade persistence/sessions.py 的 _connection_state 一致：
    // active / offered / idle。
    function connectionStateText(state) {
        switch (state) {
        case "offered":
            // 会话已申请、主机还没接单。和「添加设备等批准」不是一回事，
            // 所以文案不借用 pairing 的字眼。
            return qsTr("Waiting for the host to accept")
        case "active":
            return qsTr("Online session active")
        case "inactive":
        case "idle":
            return qsTr("Not connected")
        case "unknown":
            return qsTr("No session reported")
        default:
            return qsTr("Unknown")
        }
    }

    // 原生配对（设备码 / 证书）与上面的授权、会话互不影响。
    //
    // Kanade 自己的契约恒返回 unknown（它看不见 Sunshine 的证书信任），
    // 所以 modelData.nativePairing 今天只可能是 unknown。下面多认得三个
    // 取值（unpaired / paired / mismatch），是为了将来原生流程真的报来
    // 结果时不必改这一页；在它落地之前，任何非 unknown 的输入都不会从
    // 这个页面产生 —— 不把「已授权」画成「已配对」，也不把「已配对」
    // 画成「可串流」。
    function nativePairingText(state) {
        switch (state) {
        case "unpaired":
            return qsTr("Not paired")
        case "paired":
            return qsTr("Paired")
        case "mismatch":
            // 证书变了或被钉扎拒绝：必须重新配对，不自动接受新证书。
            return qsTr("Certificate changed — pairing required")
        case "unknown":
            return qsTr("Not checked over the online data path")
        default:
            return qsTr("Unknown")
        }
    }

    function runtimeConfigurationText(code) {
        switch (code) {
        case "manifest_missing":
            return qsTr("Online setup is not available. Check this Moonlight installation or ask your administrator for help.")
        case "manifest_invalid":
            return qsTr("The online runtime manifest could not be verified. Check the folder or ask your administrator for a valid manifest.")
        case "transport_unavailable":
            return qsTr("This Moonlight build does not have a compatible Kanade transport.")
        case "transport_abi_mismatch":
            return qsTr("The bundled Kanade transport is incompatible with this Moonlight build.")
        default:
            return qsTr("This build does not support the managed online data path.")
        }
    }

    // ---- 操作 ----

    // The controller's authenticated origin is already canonical and passed
    // the native HTTP consent gate. Never open text from the address field.
    function openPortal() {
        if (!KanadeController.authenticated || !KanadeController.origin)
            return
        portalOpenError.visible = !Qt.openUrlExternally(KanadeController.origin + "/")
    }

    function submitLogin() {
        if (KanadeController.busy || page.authenticated || httpConsentDialog.visible) {
            return
        }

        var url = urlField.text.trim()
        if (url === "") {
            return
        }
        if (!/^https?:\/\/.+/i.test(url)) {
            urlError.visible = true
            return
        }
        urlError.visible = false

        if (/^http:\/\//i.test(url)) {
            const address = KanadeController.httpLoginConsentAddress(url)
            if (address === "") {
                urlError.visible = true
                return
            }
            httpConsentDialog.endpoint = address
            httpConsentDialog.open()
            return
        }
        KanadeController.startBrowserLogin(url, "")
    }


    // 登录还没回来时的退路：退出既取消这次登录，也清掉内存凭据和密码框。
    // 控制器把迟到回调按代际丢弃，所以这里不需要额外的「取消」标记。
    function cancelLogin() {
        KanadeController.cancelBrowserLogin()
    }

    function submitAddDevice() {
        if (!page.authenticated || page.section !== KanadeDevices.AddDevice ||
                KanadeController.busy || page.requestPending) {
            return
        }

        var code = codeField.text.trim()
        var secret = addPasswordField.text
        if (code === "") {
            return
        }
        if (page.addMethod === "password" && secret === "") {
            return
        }

        addPasswordField.text = ""
        codeField.text = ""
        KanadeController.addDevice(code, page.addMethod,
                                   page.addMethod === "password" ? secret : "")
    }

    function clearSecrets() {
        addPasswordField.text = ""
        codeField.text = ""
    }

    // 服务端给的字符串一律当纯文本。
    //
    // 页面自己的 Text 都写了 textFormat: Text.PlainText；但两处宿主是共享
    // 组件 —— SettingsCard 的副标题和 NavigableMessageDialog 的正文 —— 它们的
    // Text 没写 textFormat，默认 AutoText 会把 '<b>…</b>' 当标记解析。这两处
    // 都要拼外部字符串（服务地址、主机名），所以先按 HTML 转义再拼：即便走
    // 富文本路径，也只会画出字面的尖括号，不会解析标签，更不会去加载
    // <img src=…> 之类的外部资源。
    function asPlainText(value) {
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
    }

    function focusFirstControl() {
        if (!supported)
            return
        if (authenticated) {
            const tab = section === KanadeDevices.AddDevice ? addDeviceTab
                      : section === KanadeDevices.DeviceList ? deviceListTab : accountTab
            tab.forceActiveFocus(Qt.TabFocusReason)
        } else
            urlField.forceActiveFocus(Qt.TabFocusReason)
    }

    // ---- 崩溃转储抑制（安全门，无视觉变化）----
    //
    // 本机的崩溃处理器会把进程内存写进转储，而内存里在提交前就有密码框的
    // 明文。在线页一旦渲染凭据输入，就必须先把这条路径关掉：
    //   * 只在本页真的可见时调用，不因为应用启动而影响纯局域网会话；
    //   * 调用本身没有界面表现，也不改任何控件状态；
    //   * 重复调用必须是无害的（控制器按会话幂等，见方法名 disable*）。
    //
    // Component.onCompleted 覆盖「首次进入本页」；onVisibleChanged 覆盖
    // 页面被缓存后又重新显示的情况。两处走同一个函数，用
    // typeof 检查兜住「控制器尚未落地该方法」的构建 —— 未定义的属性在
    // QML 里读到 undefined，直接调用则会抛 TypeError，这里不允许页面
    // 因为一个尚未接线的安全钩子而加载失败。
    //
    // 注意：这个门只跟进「可见」这一件事，与 onlineState 无关。页面隐藏
    // （例如 StreamSegue 覆盖）时不去撤销任何会话状态。
    function ensureCredentialDumpSuppression() {
        if (!page.visible) {
            return
        }
        if (typeof KanadeController.disableCredentialDumps === "function") {
            KanadeController.disableCredentialDumps()
        }
    }

    Component.onCompleted: page.ensureCredentialDumpSuppression()
    onVisibleChanged: page.ensureCredentialDumpSuppression()

    // 和 SettingsView 同一个约定：Tab/BackTab 走焦点链，手柄导航模式在
    // 页面激活期间打开，离开时恢复。
    StackView.onActivated: {
        if (SdlGamepadKeyNavigation.gamepadUiNavigationEnabled()) {
            SdlGamepadKeyNavigation.setUiNavMode(true)
        }

        // 进入页面拉一次设备快照（只读，安全可重复）；之后只由用户显式刷新。
        if (supported && authenticated) {
            KanadeController.refreshDevices()
        }

        if (SdlGamepadKeyNavigation.gamepadUiNavigationEnabled() &&
                SdlGamepadKeyNavigation.getConnectedGamepads() > 0) {
            focusFirstControl()
        }
    }

    StackView.onDeactivating: {
        SdlGamepadKeyNavigation.setUiNavMode(false)
        clearSecrets()
    }

    // 工具栏「向下」或 StackView 切页会把焦点丢给这个壳，转交给第一个
    // 可操作控件，不停在看不见的死点上（和 SettingsView 同一处理）。
    onActiveFocusChanged: {
        if (activeFocus && Window.window && Window.window.activeFocusItem === page) {
            focusFirstControl()
        }
    }

    // ---- 密码输入框 ----
    //
    // 故意不继承 HardTextField。HardTextField 挂了 Keys.onMenuPressed →
    // window.gamepadOsk.openFor()，而 GamepadKeyboard.qml:30–32 会把
    // field.text 原样抄进它自己的缓冲框（第 104 行，一个不掩码的
    // HardTextField）。也就是说：走那条路的密码会明晃晃上屏。
    //
    // 所以密码与设备码不用屏幕键盘：外观和 HardTextField 一致，
    // 但不挂那个键。全局的 GamepadKeyboard 一行没动，别的页面
    // （IP、搜索、设置）照旧能调它。
    component SecretField: TextField {
        id: secretField

        color: Theme.text
        placeholderTextColor: Theme.textFaint
        selectByMouse: true
        hoverEnabled: true

        font.family: Theme.fontMono
        font.pointSize: Theme.fontBody

        leftPadding: Theme.spaceSm
        rightPadding: Theme.spaceSm
        topPadding: Theme.spaceXs
        bottomPadding: Theme.spaceXs

        echoMode: TextInput.Password
        // 掩码就是掩码：连「最后一个字符短暂显示」也不开
        passwordMaskDelay: 0
        // 输入法不记忆、不联想，也不把候选留在屏幕上
        inputMethodHints: Qt.ImhHiddenText | Qt.ImhSensitiveData |
                          Qt.ImhNoPredictiveText

        // 明确吞掉「呼出屏幕键盘」这个键。
        //
        // HardTextField 就是在这个键上开 OSK 的；不接这一路，键会继续上浮到
        // main.qml 的 StackView（它把同一个键映射成「打开设置」），在密码框上
        // 按一下 X 就会莫名切页。这里直接吃掉，密码框上什么都不发生。
        Keys.onMenuPressed: function(event) {
            event.accepted = true
        }

        background: Rectangle {
            implicitWidth: 120
            implicitHeight: 32

            radius: 0
            color: Theme.ink
            border.width: secretField.activeFocus ? 2 : 1
            border.color: secretField.activeFocus ? Theme.accent
                                                  : (secretField.hovered ? Theme.lineStrong
                                                                         : Theme.line)

            Behavior on border.color {
                ColorAnimation { duration: Theme.durFast }
            }
        }
    }

    GridLayout {
        id: sectionLayout
        readonly property bool compact: width < 760
        anchors {
            fill: parent
            topMargin: 72
            leftMargin: Theme.spaceLg
            rightMargin: Theme.spaceLg
            bottomMargin: Theme.spaceSm
        }
        columns: compact ? 1 : 2
        rowSpacing: Theme.spaceMd
        columnSpacing: Theme.spaceLg

        Rectangle {
            Layout.fillWidth: sectionLayout.compact
            Layout.preferredWidth: 210
            Layout.preferredHeight: sidebar.implicitHeight + Theme.spaceMd * 2
            Layout.alignment: Qt.AlignTop
            color: Theme.surfaceLayer
            border.color: Theme.line

            GridLayout {
                id: sidebar
                x: Theme.spaceMd
                y: Theme.spaceMd
                width: parent.width - Theme.spaceMd * 2
                columns: sectionLayout.compact ? 2 : 1
                columnSpacing: Theme.spaceSm
                rowSpacing: Theme.spaceXs

                MicroLabel {
                    Layout.columnSpan: sidebar.columns
                    Layout.fillWidth: true
                    text: qsTr("Kanade online mode")
                    color: Theme.accent
                }
                HardButton {
                    id: accountTab
                    objectName: "kanadeAccountTab"
                    Layout.columnSpan: sidebar.columns
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    text: qsTr("Account overview")
                    primary: page.section === KanadeDevices.Account
                    Accessible.selected: primary
                    onClicked: page.selectSection(KanadeDevices.Account)
                    Keys.onReturnPressed: clicked()
                    Keys.onEnterPressed: clicked()
                    Keys.onRightPressed: if (addDeviceTab.enabled) addDeviceTab.forceActiveFocus(Qt.TabFocusReason)
                    Keys.onDownPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
                }
                HardButton {
                    id: addDeviceTab
                    objectName: "kanadeAddDeviceTab"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    text: qsTr("Add device")
                    enabled: page.supported && page.authenticated
                    primary: page.section === KanadeDevices.AddDevice
                    Accessible.selected: primary
                    onClicked: page.selectSection(KanadeDevices.AddDevice)
                    Keys.onReturnPressed: clicked()
                    Keys.onEnterPressed: clicked()
                    Keys.onLeftPressed: accountTab.forceActiveFocus(Qt.TabFocusReason)
                    Keys.onUpPressed: accountTab.forceActiveFocus(Qt.TabFocusReason)
                    Keys.onRightPressed: deviceListTab.forceActiveFocus(Qt.TabFocusReason)
                    Keys.onDownPressed: {
                        if (sectionLayout.compact && page.section === KanadeDevices.AddDevice && codeField.enabled)
                            codeField.forceActiveFocus(Qt.TabFocusReason)
                        else
                            deviceListTab.forceActiveFocus(Qt.TabFocusReason)
                    }
                }
                HardButton {
                    id: deviceListTab
                    objectName: "kanadeDeviceListTab"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    text: qsTr("Device list")
                    enabled: page.supported && page.authenticated
                    primary: page.section === KanadeDevices.DeviceList
                    Accessible.selected: primary
                    onClicked: page.selectSection(KanadeDevices.DeviceList)
                    Keys.onReturnPressed: clicked()
                    Keys.onEnterPressed: clicked()
                    Keys.onLeftPressed: addDeviceTab.forceActiveFocus(Qt.TabFocusReason)
                    Keys.onUpPressed: (sectionLayout.compact ? accountTab : addDeviceTab).forceActiveFocus(Qt.TabFocusReason)
                    Keys.onDownPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
                }
            }
        }

        SettingsScrollArea {
            id: scrollArea
            Layout.fillWidth: true
            Layout.fillHeight: true

            Column {
                id: contentColumn
                width: parent.width
                spacing: Theme.spaceLg

                // 错误横幅：只显示白名单文案，永不回显原始错误。
                Panel {
                    width: parent.width
                    visible: page.errorText !== ""
                    height: visible ? errorBannerText.implicitHeight + Theme.spaceMd * 2 : 0

                    fill: Theme.surfaceLayer
                    accentBarColor: Theme.danger
                    accentBarWidth: Theme.accentBar

                    Text {
                        id: errorBannerText
                        anchors {
                            left: parent.left
                            right: parent.right
                            top: parent.top
                            margins: Theme.spaceMd
                        }
                        text: page.errorText
                        color: Theme.text
                        font.family: Theme.fontSans
                        font.pointSize: Theme.fontRowTitle
                        wrapMode: Text.Wrap
                    }
                }

                // 页头：先说清楚这一页管什么、不管什么。
                //
                // 当前构建不含在线控制面时，这里只剩一条「此版本没有」的说明；
                // 含控制面时，把「服务帐号」「在线授权」「能不能串流」三件事分开摆，
                // 并且永远把结论落在「数据面到底通没通」上，不留给用户猜。
                SettingsCard {
                    visible: page.section === KanadeDevices.Account
                    title: qsTr("Account overview")
                    subtitle: page.supported
                               ? qsTr("Connect from Computers or Device list. Online mode requires a reachable host on the same LAN or a private overlay network; it never switches to a saved local PC.")
                                + " " + qsTr("Online sessions do not send microphone audio. Your LAN microphone setting stays unchanged.")
                              : ""

                    Text {
                        width: parent.width
                        visible: !page.supported
                        text: qsTr("Online mode is not available in this build. Devices on your local network work as before.")
                        color: Theme.textSettingsSubtitle
                        font.family: Theme.fontSans
                        font.pointSize: Theme.fontSettingsSubtitle
                        font.weight: Font.Medium
                        wrapMode: Text.Wrap
                    }

                    GridLayout {
                        width: parent.width
                        visible: page.supported
                        columns: 2
                        columnSpacing: Theme.spaceLg
                        rowSpacing: Theme.spaceSm

                        MicroLabel {
                            text: qsTr("Account")
                            Layout.minimumWidth: 120
                        }
                        Text {
                            Layout.fillWidth: true
                            text: page.authenticated && KanadeController.origin !== ""
                                  ? KanadeController.origin
                                  : qsTr("Not signed in")
                            // 地址是外部字符串，按纯文本画
                            textFormat: Text.PlainText
                            color: page.authenticated ? Theme.text : Theme.textDim
                            font.family: Theme.fontMono
                            font.pointSize: Theme.fontBody
                            wrapMode: Text.WrapAnywhere
                        }

                        MicroLabel {
                            text: qsTr("Online data path")
                            Layout.minimumWidth: 120
                            Layout.alignment: Qt.AlignTop
                            elide: Text.ElideNone
                            wrapMode: Text.Wrap
                        }
                        Text {
                            Layout.fillWidth: true
                            // 和会话卡、设备行读同一个接缝，不在这里另写一句常量，
                            // 免得三处各说各话。局域网列表是另一条路，不是回落 ——
                            // 文案把这两件事分开说。
                        text: KanadeController.onlineSupported || KanadeController.runtimeConfigurationStatus === "configured"
                                  ? qsTr("Online setup is ready. Connect from Computers or Device list.")
                                  : page.runtimeConfigurationText(KanadeController.runtimeConfigurationStatus)
                            color: Theme.textFaint
                            font.family: Theme.fontSans
                            font.pointSize: Theme.fontBody
                            wrapMode: Text.Wrap
                        }
                    }
                }

                SettingsCard {
                    id: accountCard
                    visible: page.supported && page.section === KanadeDevices.Account
                    title: qsTr("Service account")
                    subtitle: page.authenticated
                              // SettingsCard 的副标题是共享组件里的 Text（没改它），
                              // 默认 AutoText；地址按纯文本转义后再拼进去。
                              ? qsTr("Signed in to %1").arg(page.asPlainText(KanadeController.origin))
                              : qsTr("Sign in to add and manage online devices. This does not change how local network devices work.")

                    // ---- 未登录：登录表单 ----
                    Column {
                        width: parent.width
                        visible: !page.authenticated
                        spacing: Theme.spaceMd

                        Column {
                            width: parent.width
                            spacing: Theme.spaceXs

                            MicroLabel {
                                text: qsTr("Service address")
                            }

                            HardTextField {
                                id: urlField
                                objectName: "kanadeServiceAddress"
                                width: Math.min(parent.width, 420)
                                placeholderText: "https://kanade.example.com"
                                inputMethodHints: Qt.ImhUrlCharactersOnly
                                enabled: !KanadeController.busy
                                Accessible.name: qsTr("Service address")

                                Keys.onReturnPressed: page.submitLogin()
                                Keys.onEnterPressed: page.submitLogin()
                            }

                            Text {
                                id: urlError
                                visible: false
                                width: parent.width
                                text: qsTr("Enter the full service address, starting with https:// or http://.")
                                color: Theme.danger
                                font.family: Theme.fontSans
                                font.pointSize: Theme.fontBody
                                wrapMode: Text.Wrap
                            }
                        }

                        Text {
                            width: parent.width
                            visible: KanadeController.authorizationCode !== ""
                            textFormat: Text.PlainText
                            text: qsTr("Confirm this code in your browser: %1").arg(KanadeController.authorizationCode)
                            color: Theme.text
                            font.family: Theme.fontSans
                            font.pointSize: Theme.fontBody
                            wrapMode: Text.Wrap
                        }

                        HardProgress {
                            width: parent.width
                            visible: KanadeController.busy
                            running: KanadeController.busy
                        }

                        Flow {
                            width: parent.width
                            spacing: Theme.spaceSm

                            HardButton {
                                objectName: "kanadeStartSignIn"
                                text: qsTr("Start sign-in")
                                primary: true
                                visible: !page.loginInFlight
                                enabled: !KanadeController.busy && urlField.text.trim() !== ""

                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()

                                onClicked: page.submitLogin()
                            }

                            HardButton {
                                text: qsTr("Open authorization page in browser")
                                primary: true
                                visible: KanadeController.authorizationCode !== ""
                                onClicked: KanadeController.openAuthorizationPage()
                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()
                            }

                            HardButton {
                                text: qsTr("Forget local identity")
                                visible: !page.loginInFlight && KanadeController.origin !== ""
                                enabled: !KanadeController.busy
                                onClicked: forgetInstallationDialog.open()
                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()
                            }

                            // 登录请求在飞时给一条明确的退路：退出即取消，
                            // 不用等超时。控制器把迟到回调按代际丢弃。
                            HardButton {
                                text: qsTr("Cancel sign-in")
                                visible: page.loginInFlight

                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()

                                onClicked: page.cancelLogin()
                            }
                        }
                    }

                    // ---- 已登录：状态与操作 ----
                    Column {
                        width: parent.width
                        visible: page.authenticated
                        spacing: Theme.spaceMd

                        HardProgress {
                            width: parent.width
                            visible: KanadeController.busy
                            running: KanadeController.busy
                        }

                        Flow {
                            width: parent.width
                            spacing: Theme.spaceSm

                            HardButton {
                                id: signOutButton
                                text: qsTr("Sign out")
                                enabled: !KanadeController.busy

                                onClicked: {
                                    // 记住地址方便下次登录；密码永远不留。
                                    var previousOrigin = KanadeController.origin
                                    page.clearSecrets()
                                    KanadeController.logout()
                                    if (urlField.text.trim() === "" && previousOrigin !== "") {
                                        urlField.text = previousOrigin
                                    }
                                }

                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()
                            }

                            HardButton {
                                text: qsTr("Forget local identity")
                                enabled: !KanadeController.busy
                                onClicked: forgetInstallationDialog.open()

                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()
                            }
                        }

                        Text {
                            width: parent.width
                            text: qsTr("Signing out revokes this Moonlight installation in Kanade. It does not remove Sunshine PIN pairing. If Kanade is offline, you can forget the local identity without revoking it.")
                            color: Theme.textFaint
                            font.family: Theme.fontSans
                            font.pointSize: Theme.fontBody
                            wrapMode: Text.Wrap
                        }

                        HardButton {
                            text: qsTr("Open Kanade portal")
                            onClicked: page.openPortal()
                            Keys.onReturnPressed: clicked()
                            Keys.onEnterPressed: clicked()
                        }

                        Text {
                            width: parent.width
                            text: qsTr("Opens this service in your browser. Browser sign-in is separate from Moonlight sign-in and Sunshine PIN pairing.")
                            wrapMode: Text.WordWrap
                            color: Theme.textFaint
                            font.family: Theme.fontSans
                        }

                        Text {
                            id: portalOpenError
                            visible: false
                            width: parent.width
                            text: qsTr("Could not open the browser. Open the service address shown above instead.")
                            wrapMode: Text.WordWrap
                            color: Theme.danger
                            font.family: Theme.fontSans
                        }
                    }
                }

                SettingsCard {
                    visible: page.supported && page.authenticated && page.section === KanadeDevices.Account
                    title: qsTr("Online data folder")
                    Text {
                        width: parent.width
                        textFormat: Text.PlainText
                        text: KanadeController.runtimeDirectory
                        visible: text !== ""
                        color: Theme.textDim
                        wrapMode: Text.WrapAnywhere
                    }

                    HardButton {
                        text: qsTr("Browse online data folder…")
                        visible: KanadeController.runtimeDirectoryEditable
                        onClicked: {
                            runtimeFolderDialog.currentFolder = KanadeController.runtimeDirectoryUrl
                            runtimeFolderDialog.open()
                        }
                    }

                    Text {
                        width: parent.width
                        visible: text !== ""
                        textFormat: Text.PlainText
                        text: page.runtimeFolderError
                        color: Theme.textDim
                        wrapMode: Text.Wrap
                    }
                }

                SettingsCard {
                    id: devicesCard
                    visible: page.supported && page.authenticated && page.section === KanadeDevices.DeviceList
                    title: qsTr("Device list")
                    subtitle: qsTr("Devices authorized with this installation. Removing an authorization never changes Sunshine pairing on the host.")

                    HardButton {
                        objectName: "kanadeRefreshDevices"
                        text: qsTr("Refresh devices")
                        enabled: !KanadeController.busy
                        onClicked: KanadeController.refreshDevices()

                        Keys.onReturnPressed: clicked()
                        Keys.onEnterPressed: clicked()
                    }

                    Column {
                        width: parent.width
                        visible: !KanadeController.devices || KanadeController.devices.length === 0
                        spacing: Theme.spaceSm

                        Text {
                            width: parent.width
                            text: qsTr("No devices added yet. Use the device code shown on the host to add one.")
                            color: Theme.textDim
                            font.family: Theme.fontSans
                            font.pointSize: Theme.fontBody
                            wrapMode: Text.Wrap
                        }

                        HardButton {
                            objectName: "kanadeEmptyAddDevice"
                            text: qsTr("Add device")
                            primary: true
                            onClicked: {
                                page.selectSection(KanadeDevices.AddDevice)
                                addDeviceTab.forceActiveFocus(Qt.TabFocusReason)
                            }
                            Keys.onReturnPressed: clicked()
                            Keys.onEnterPressed: clicked()
                        }
                    }

                    Repeater {
                        model: KanadeController.devices
                        // Repeater 自己是零尺寸的可见 Item，Column 会给它留一格
                        // 间距。delegate 挂在父级 Column 上、不受影响，所以把它
                        // 自己藏起来。
                        visible: false

                        delegate: Item {
                            id: deviceRow
                            width: parent ? parent.width : 0
                            height: deviceLayout.implicitHeight + Theme.spaceMd

                            // 主机名是服务端给的字符串，永远按纯文本渲染：
                            // 不解析标签、不加载图片、不跟随链接。
                            readonly property string deviceName:
                                (modelData.name !== undefined && modelData.name !== "")
                                ? String(modelData.name) : qsTr("Unnamed host")

                            Rectangle {
                                anchors {
                                    left: parent.left
                                    right: parent.right
                                    bottom: parent.bottom
                                }
                                height: 1
                                color: Theme.line
                                // 最后一行不画分隔线，避免和卡片下沿贴出双线
                                visible: deviceRow.parent &&
                                         deviceRow.parent.children[deviceRow.parent.children.length - 1] !== deviceRow
                            }

                            GridLayout {
                                id: deviceLayout
                                anchors {
                                    left: parent.left
                                    right: parent.right
                                    top: parent.top
                                    leftMargin: Theme.spaceMd
                                    rightMargin: Theme.spaceMd
                                    topMargin: Theme.spaceMd
                                }
                                columns: deviceRow.width < Theme.settingsRowStackBreakpoint ? 1 : 2
                                columnSpacing: Theme.spaceLg
                                rowSpacing: Theme.spaceSm

                                Column {
                                    Layout.fillWidth: true
                                    spacing: Theme.spaceXs

                                    Text {
                                        width: parent.width
                                        text: deviceRow.deviceName
                                        // 服务端给的主机名按纯文本画，不解释成富文本
                                        textFormat: Text.PlainText
                                        color: Theme.text
                                        font.family: Theme.fontSans
                                        font.pointSize: Theme.fontRowTitle
                                        font.weight: Font.DemiBold
                                        elide: Text.ElideRight
                                    }

                                    // 四种状态分行显示，互不冒充：
                                    // 已添加授权 ≠ 会话在跑 ≠ 原生已配对 ≠ 可串流。
                                    GridLayout {
                                        columns: 2
                                        columnSpacing: Theme.spaceMd
                                        rowSpacing: Theme.spaceXs

                                        MicroLabel {
                                            text: qsTr("Authorization")
                                            Layout.minimumWidth: 96
                                        }
                                        Text {
                                            text: qsTr("Added")
                                            color: Theme.accent
                                            font.family: Theme.fontSans
                                            font.pointSize: Theme.fontBody
                                        }

                                        MicroLabel {
                                            text: qsTr("Kanade session")
                                            Layout.minimumWidth: 96
                                        }
                                        Text {
                                            text: page.connectionStateText(modelData.connectionState)
                                            color: Theme.textDim
                                            font.family: Theme.fontSans
                                            font.pointSize: Theme.fontBody
                                            wrapMode: Text.Wrap
                                            Layout.fillWidth: true
                                        }

                                        MicroLabel {
                                            text: qsTr("Native pairing")
                                            Layout.minimumWidth: 96
                                        }
                                        // 云端观测不到 Sunshine 原生配对；真实结果只能
                                        // 来自选定端点的原生配对流程，所以这里守 unknown。
                                        Text {
                                            text: page.nativePairingText(modelData.nativePairing)
                                            color: Theme.textDim
                                            font.family: Theme.fontSans
                                            font.pointSize: Theme.fontBody
                                            wrapMode: Text.Wrap
                                            Layout.fillWidth: true
                                        }

                                    }
                                }

                                Column {
                                    Layout.alignment: Qt.AlignTop | Qt.AlignRight
                                    spacing: Theme.spaceSm

                                    HardButton {
                                        text: qsTr("Remove")
                                        enabled: !KanadeController.busy

                                        onClicked: {
                                            removeGrantDialog.grantId = modelData.grantId
                                            removeGrantDialog.deviceName =
                                                page.asPlainText(deviceRow.deviceName)
                                            removeGrantDialog.open()
                                        }

                                        Keys.onReturnPressed: clicked()
                                        Keys.onEnterPressed: clicked()
                                    }

                                    KanadeConnectButton {
                                        objectName: "managedDeviceConnect"
                                        device: modelData
                                        connectionDialog: page.Window.window ? page.Window.window.onlineConnection : null
                                    }
                                }
                            }
                        }
                    }
                }

                SettingsCard {
                    id: addDeviceCard
                    visible: page.supported && page.authenticated && page.section === KanadeDevices.AddDevice
                    title: qsTr("Add a device")
                    subtitle: qsTr("Use the device code shown by the host. Adding a device creates an authorization only — it does not pair with Sunshine and does not open a stream.")

                    Column {
                        width: parent.width
                        spacing: Theme.spaceMd

                        Column {
                            width: parent.width
                            spacing: Theme.spaceXs

                            MicroLabel {
                                text: qsTr("Device code")
                            }

                            SecretField {
                                id: codeField
                                objectName: "kanadeDeviceCode"
                                width: Math.min(parent.width, 420)
                                placeholderText: qsTr("Code shown on the host")
                                enabled: !KanadeController.busy && !page.requestPending
                                Accessible.name: qsTr("Device code")

                                Keys.onReturnPressed: page.submitAddDevice()
                                Keys.onEnterPressed: page.submitAddDevice()
                            }
                        }

                        Column {
                            width: parent.width
                            spacing: Theme.spaceXs

                            MicroLabel {
                                text: qsTr("Approval method")
                            }

                            // 两种方式是一组互斥选择，所以做成同一排的选中态按钮，
                            // 而不是两个各自独立的主按钮。
                            Flow {
                                width: parent.width
                                spacing: Theme.spaceSm

                                HardButton {
                                    text: qsTr("Device code + add password")
                                    primary: page.addMethod === "password"
                                    enabled: !KanadeController.busy && !page.requestPending
                                    onClicked: page.addMethod = "password"

                                    Keys.onReturnPressed: clicked()
                                    Keys.onEnterPressed: clicked()
                                }

                                HardButton {
                                    text: qsTr("Ask host to approve (device code required)")
                                    primary: page.addMethod === "confirm"
                                    enabled: !KanadeController.busy && !page.requestPending
                                    onClicked: {
                                        page.addMethod = "confirm"
                                        // 切到主机批准就不再需要添加密码，清掉残留
                                        addPasswordField.text = ""
                                    }

                                    Keys.onReturnPressed: clicked()
                                    Keys.onEnterPressed: clicked()
                                }
                            }

                            Text {
                                width: parent.width
                                text: page.addMethod === "confirm"
                                      ? qsTr("The host approves the same device code from its own Kanade companion. The device code is still required.")
                                      : qsTr("The host accepts the device code together with the add password.")
                                color: Theme.textFaint
                                font.family: Theme.fontSans
                                font.pointSize: Theme.fontBody
                                wrapMode: Text.Wrap
                            }
                        }

                        Column {
                            width: parent.width
                            spacing: Theme.spaceXs
                            visible: page.addMethod === "password"

                            MicroLabel {
                                text: qsTr("Add password")
                            }

                            SecretField {
                                id: addPasswordField
                                objectName: "kanadeAddPassword"
                                width: Math.min(parent.width, 420)
                                placeholderText: qsTr("Add password")
                                enabled: !KanadeController.busy && !page.requestPending
                                Accessible.name: qsTr("Add password")

                                Keys.onReturnPressed: page.submitAddDevice()
                                Keys.onEnterPressed: page.submitAddDevice()
                            }
                        }

                        Row {
                            spacing: Theme.spaceSm

                            HardButton {
                                text: qsTr("Add device")
                                primary: true
                                enabled: !KanadeController.busy &&
                                         !page.requestPending &&
                                         codeField.text.trim() !== "" &&
                                         (page.addMethod === "confirm" || addPasswordField.text !== "")

                                Keys.onReturnPressed: clicked()
                                Keys.onEnterPressed: clicked()

                                onClicked: page.submitAddDevice()
                            }
                        }

                        // 等待主机批准：给一条能立刻取消的出口。
                        // 可点与否由控制器判定，QML 不按 busy 提前锁死。
                        Panel {
                            width: parent.width
                            visible: page.requestPending
                            height: visible ? pendingRow.implicitHeight + Theme.spaceMd * 2 : 0

                            fill: Theme.surface2
                            accentBarColor: Theme.accent
                            accentBarWidth: Theme.accentBar

                            RowLayout {
                                id: pendingRow

                                anchors {
                                    left: parent.left
                                    right: parent.right
                                    top: parent.top
                                    margins: Theme.spaceMd
                                }
                                spacing: Theme.spaceMd

                                Column {
                                    Layout.fillWidth: true
                                    spacing: Theme.spaceXs

                                    Text {
                                        width: parent.width
                                        text: page.pairStateText(KanadeController.pairState)
                                        color: Theme.text
                                        font.family: Theme.fontSans
                                        font.pointSize: Theme.fontRowTitle
                                        font.weight: Font.DemiBold
                                        wrapMode: Text.Wrap
                                    }

                                    Text {
                                        width: parent.width
                                        text: qsTr("You can cancel at any time; the request then ends on the service.")
                                        color: Theme.textDim
                                        font.family: Theme.fontSans
                                        font.pointSize: Theme.fontBody
                                        wrapMode: Text.Wrap
                                    }
                                }

                                HardButton {
                                    objectName: "kanadeCancelPair"
                                    text: qsTr("Cancel request")

                                    Keys.onReturnPressed: clicked()
                                    Keys.onEnterPressed: clicked()

                                    onClicked: KanadeController.cancelPair()
                                }
                            }
                        }

                        Text {
                            visible: !page.requestPending && text !== ""
                            width: parent.width
                            text: page.pairStateText(KanadeController.pairState)
                            color: Theme.textDim
                            font.family: Theme.fontSans
                            font.pointSize: Theme.fontBody
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }
        }
    }

    NavigableMessageDialog {
        id: httpConsentDialog
        objectName: "kanadeHttpConsent"
        requireExplicitConfirmation: true
        property string endpoint: ""
        standardButtons: Dialog.Ok | Dialog.Cancel
        textFormat: Text.PlainText
        text: qsTr("Use unencrypted HTTP for sign-in and automatic online connections?\n\n%1\n\nSomeone on the network could read your sign-in or session token and replace the device public keys or other device information returned by Kanade. Stream media is still encrypted.\n\nUse HTTPS if possible.").arg(endpoint)
        onAccepted: {
            if (!KanadeController.busy && !page.authenticated && endpoint !== "" &&
                    KanadeController.httpLoginConsentAddress(urlField.text.trim()) === endpoint) {
                KanadeController.startBrowserLogin(endpoint, endpoint)
            }
        }
        onClosed: {
            endpoint = ""
        }
    }

    NavigableMessageDialog {
        id: removeGrantDialog

        property string grantId: ""
        // 已经按纯文本转义过的显示名（见 asPlainText）。
        property string deviceName: ""

        text: qsTr("Remove the authorization for '%1'? The host must share a new device code before it can be added again. Sunshine pairing on the host is not affected.").arg(deviceName)
        standardButtons: Dialog.Ok | Dialog.Cancel

        onAccepted: {
            if (page.authenticated && page.section === KanadeDevices.DeviceList && grantId !== "")
                KanadeController.removeGrant(grantId)
        }

        onClosed: {
            grantId = ""
            deviceName = ""
        }
    }

    NavigableMessageDialog {
        id: forgetInstallationDialog

        text: qsTr("Forget this installation? This PC's identity for the service is removed and you are signed out. Authorizations granted to this installation stop working here. Nothing is revoked on the service itself.")
        standardButtons: Dialog.Ok | Dialog.Cancel

        onAccepted: {
            page.clearSecrets()
            KanadeController.forgetInstallation()
        }
    }
}
