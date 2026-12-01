import QtQuick
import QtQuick.Controls
import QtTest
import Kanade 1.0
import "../../../app/gui" as Gui

TestCase {
    name: "OnlineConnectionEntrances"
    when: windowShown && window.visible

    ApplicationWindow {
        id: window
        width: 1050
        height: 800
        visible: true
        property string backgroundImageUrl: ""
        readonly property alias onlineConnection: connection

        StackView {
            id: stackView
            anchors.fill: parent
        }

        Gui.KanadeConnectionDialog {
            id: connection
            controller: KanadeController
            navigationStack: stackView
            streamSegueUrl: Qt.resolvedUrl("StreamFixture.qml")
        }
    }

    Component { id: home; Gui.PcView {} }
    Component { id: management; Gui.KanadeDevices {} }

    function init() {
        window.width = 1050
        KanadeController.reset()
    }

    function cleanup() {
        connection.close()
        tryCompare(connection, "visible", false)
        if (connection.streaming)
            stackView.currentItem.finish()
        stackView.clear(StackView.Immediate)
    }

    function control(parent, name) {
        tryVerify(function() { return findChild(parent, name) !== null })
        const child = findChild(parent, name)
        tryCompare(child, "visible", true)
        tryVerify(function() { return child.width > 0 && child.height > 0 })
        wait(40) // Commit the polish/layout pass before injecting a pointer event.
        return child
    }

    function exerciseLaunch(component, trigger, needsPin) {
        const source = stackView.push(component, {}, StackView.Immediate)
        if (component === management) {
            verify(!findChild(source, trigger).visible)
            mouseClick(control(source, "kanadeDeviceListTab"))
        }
        mouseClick(control(source, trigger))
        tryCompare(connection, "opened", true)
        compare(stackView.currentItem, source)
        compare(KanadeController.lastGrant, "grant-1")
        compare(KanadeController.lastHost, "host-1")
        compare(KanadeController.startCount, 1)

        KanadeController.makeReady(needsPin)
        if (needsPin) {
            const pin = control(connection.contentItem, "kanadeConnectionPin")
            compare(pin.text, "1234")
            compare(KanadeController.pairCount, 1)
            KanadeController.acceptPin()
            tryCompare(pin, "visible", false)
            compare(pin.text, "")
        } else {
            verify(!findChild(connection.contentItem, "kanadeConnectionPin").visible)
            compare(KanadeController.pairCount, 0)
        }
        const app = control(connection.contentItem, "kanadeStreamApp")
        tryCompare(stackView, "busy", false)
        mouseClick(app)
        compare(KanadeController.lastApp, "desktop-id")
        compare(KanadeController.cancelCount, 0)
        verify(stackView.currentItem !== source)
        compare(stackView.currentItem.appName, "Desktop")
        compare(stackView.currentItem.session, KanadeController.fixtureSession)
        tryCompare(stackView, "busy", false)
        stackView.currentItem.finish()
        tryCompare(stackView, "currentItem", source)
        compare(KanadeController.cancelCount, 1)
    }

    function test_home_card_launches_without_leaving_home_for_management() {
        exerciseLaunch(home, "homeOnlineConnect", true)
    }

    function test_device_connect_launches_from_devices_without_pairing_when_paired() {
        exerciseLaunch(management, "managedDeviceConnect", false)
    }

    function test_home_missing_runtime_explains_and_can_retry_without_navigation() {
        KanadeController.blocker = "manifest_missing"
        const source = stackView.push(home, {}, StackView.Immediate)
        mouseClick(control(source, "homeOnlineConnect"))
        tryCompare(connection, "opened", true)
        const status = control(connection.contentItem, "kanadeConnectionStatus")
        verify(status.text.indexOf("Account overview") !== -1)
        compare(KanadeController.startCount, 0)
        compare(stackView.currentItem, source)
        KanadeController.blocker = ""
        mouseClick(control(connection.contentItem, "kanadeConnectionRetry"))
        compare(KanadeController.startCount, 1)
        mouseClick(control(connection.contentItem, "kanadeConnectionClose"))
        tryCompare(connection, "visible", false)
        compare(KanadeController.cancelCount, 1)
        compare(stackView.currentItem, source)
    }

    function test_management_missing_runtime_and_compact_tabs() {
        window.width = 600
        const source = stackView.push(management, {}, StackView.Immediate)
        KanadeController.blocker = "transport_unavailable"
        mouseClick(control(source, "kanadeDeviceListTab"))
        const connect = control(source, "managedDeviceConnect")
        mouseClick(connect)
        tryCompare(connection, "opened", true)
        verify(control(connection.contentItem, "kanadeConnectionStatus").text.indexOf("Repair") !== -1)
        compare(KanadeController.startCount, 0)
        mouseClick(control(connection.contentItem, "kanadeConnectionClose"))
        tryCompare(connection, "visible", false)
        compare(KanadeController.cancelCount, 0)
        mouseClick(control(source, "kanadeAccountTab"))
        tryCompare(connect, "visible", false)
        window.width = 1050
    }

    function test_management_routes_and_account_scoped_inputs_data() {
        return [{ tag: "wide", width: 1050 }, { tag: "compact", width: 600 }]
    }

    function test_management_routes_and_account_scoped_inputs(data) {
        window.width = data.width
        KanadeController.devices = []
        const source = stackView.push(management, {}, StackView.Immediate)
        const account = control(source, "kanadeAccountTab")
        const add = control(source, "kanadeAddDeviceTab")
        const list = control(source, "kanadeDeviceListTab")
        const code = findChild(source, "kanadeDeviceCode")
        const password = findChild(source, "kanadeAddPassword")
        const refresh = findChild(source, "kanadeRefreshDevices")
        verify(account.primary)
        verify(!code.visible && !refresh.visible)

        mouseClick(list)
        verify(list.primary && !code.visible)
        const refreshCount = KanadeController.refreshCount
        mouseClick(control(source, refresh.objectName))
        compare(KanadeController.refreshCount, refreshCount + 1)
        mouseClick(control(source, "kanadeEmptyAddDevice"))
        verify(add.primary && !refresh.visible)
        verify(control(source, code.objectName).enabled)
        code.text = "device-code"
        password.text = "one-time-secret"
        mouseClick(list)
        compare(code.text, "")
        compare(password.text, "")

        KanadeController.pairState = "pending"
        mouseClick(add)
        verify(!code.enabled)
        tryVerify(function() { return findChild(source, "kanadeCancelPair").visible })
        mouseClick(list)
        verify(!findChild(source, "kanadeCancelPair").visible)
        compare(KanadeController.pairState, "pending")

        mouseClick(add)
        KanadeController.pairState = ""
        code.text = "another-code"
        password.text = "another-secret"
        KanadeController.origin = "https://another.example"
        compare(code.text, "")
        compare(password.text, "")
        code.text = "signed-out-code"
        KanadeController.authenticated = false
        verify(account.primary && !code.visible && !refresh.visible)
        verify(!add.enabled && !list.enabled)
        compare(code.text, "")
    }

    function test_automatic_bootstrap_requires_https_in_both_entries_data() {
        return [{ tag: "home", home: true }, { tag: "devices", home: false }]
    }

    function test_automatic_bootstrap_requires_https_in_both_entries(data) {
        KanadeController.blocker = "transport_bootstrap_https_required"
        const source = stackView.push(data.home ? home : management, {}, StackView.Immediate)
        if (!data.home)
            mouseClick(control(source, "kanadeDeviceListTab"))
        mouseClick(control(source, data.home ? "homeOnlineConnect" : "managedDeviceConnect"))
        tryCompare(connection, "opened", true)
        verify(control(connection.contentItem, "kanadeConnectionStatus").text.indexOf("HTTPS Kanade") !== -1)
        compare(KanadeController.startCount, 0)
        compare(stackView.currentItem, source)
    }

    function test_transport_failures_data() {
        return [{ tag: "endpoint-timeout-on-home", code: "transport_endpoint_timeout", home: true, hint: "in time" },
                { tag: "endpoint-invalid-on-devices", code: "transport_endpoint_invalid", home: false, hint: "could not verify" },
                { tag: "no-route-on-home", code: "transport_route_unavailable", home: true, hint: "private overlay network" },
                { tag: "transport-unavailable-on-devices", code: "transport_unavailable", home: false, hint: "Repair" }]
    }

    function test_transport_failures(data) {
        const source = stackView.push(data.home ? home : management, {}, StackView.Immediate)
        if (!data.home)
            mouseClick(control(source, "kanadeDeviceListTab"))
        mouseClick(control(source, data.home ? "homeOnlineConnect" : "managedDeviceConnect"))
        tryCompare(connection, "opened", true)
        KanadeController.failOnline(data.code)
        verify(control(connection.contentItem, "kanadeConnectionStatus").text.indexOf(data.hint) !== -1)
        mouseClick(control(connection.contentItem, "kanadeConnectionRetry"))
        compare(KanadeController.startCount, 2)
        compare(stackView.currentItem, source)
    }
}
