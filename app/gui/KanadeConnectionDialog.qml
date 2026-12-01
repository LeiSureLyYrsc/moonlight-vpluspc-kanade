import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import "theme"
import "settings"

// One window-owned attempt, shared by Home and Online devices. The controller
// is the only source of transport readiness, pairing and host app IDs.
Dialog {
    id: connection
    required property var controller
    required property Item navigationStack
    property url streamSegueUrl: Qt.resolvedUrl("StreamSegue.qml")
    property string grantId: ""
    property string hostId: ""
    property string hostName: ""
    property string localError: ""
    property bool ownsAttempt: false
    property bool streaming: false
    property bool pairRequested: false
    property bool appsRequested: false
    property var returnFocus: null

    readonly property string nativeState: controller.nativePairingState
    readonly property string onlineState: controller.onlineState
    readonly property bool matchingGrant: ownsAttempt && controller.onlineGrantId === grantId
    readonly property bool pending: ownsAttempt && !onlineEnded &&
        (!controller.onlineReady || controller.nativeBusy ||
         ((nativeState === "idle" || nativeState === "paired") && !localError))
    readonly property bool onlineEnded: onlineState === "failed" || onlineState === "closed" ||
        onlineState === "closing" || (onlineState === "idle" && controller.onlineErrorCode !== "")
    readonly property bool showPin: matchingGrant && !onlineEnded && controller.onlineReady &&
        nativeState === "pairing" && controller.nativePin !== ""
    readonly property bool showApps: matchingGrant && !onlineEnded && controller.onlineReady &&
        !controller.nativeBusy && nativeState === "appsReady"
    readonly property bool retryNative: matchingGrant && !onlineEnded && controller.onlineReady &&
        !controller.nativeBusy && (nativeState === "pinRejected" || nativeState === "failed" ||
                                    (showApps && controller.nativeApps.length === 0))

    objectName: "kanadeConnectionDialog"
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape
    anchors.centerIn: Overlay.overlay
    width: Math.max(0, Math.min(520, parent ? parent.width - 24 : 520))
    padding: Theme.spaceLg

    function connectTo(row, source) {
        if (opened || visible || streaming || !row || !row.grantId || !row.hostId)
            return
        grantId = row.grantId
        hostId = row.hostId
        hostName = row.name || qsTr("Unnamed host")
        returnFocus = source
        begin()
        open()
    }

    function begin() {
        const blocker = controller.onlineStartBlocker(grantId, hostId)
        localError = blockerText(blocker)
        if (blocker !== "")
            return
        if (typeof controller.disableCredentialDumps === "function")
            controller.disableCredentialDumps()
        pairRequested = false
        appsRequested = false
        ownsAttempt = true
        controller.startOnlineSessionForGrant(grantId, hostId)
        scheduleAdvance()
    }

    function scheduleAdvance() {
        Qt.callLater(advance)
    }

    function advance() {
        if (!matchingGrant || streaming || onlineEnded || !controller.onlineReady || controller.nativeBusy)
            return
        if (nativeState === "idle" && !pairRequested) {
            pairRequested = true
            controller.beginNativePairing()
        } else if (nativeState === "paired" && !appsRequested) {
            appsRequested = true
            controller.refreshNativeApps()
        }
    }

    Connections {
        target: connection.controller
        function onOnlineChanged() { connection.scheduleAdvance() }
        function onNativeChanged() { connection.scheduleAdvance() }
    }

    function retry() {
        if (retryNative) {
            localError = ""
            if (appsRequested || showApps)
                controller.refreshNativeApps()
            else
                controller.beginNativePairing()
        } else {
            ownsAttempt = false
            begin()
        }
    }

    function endAttempt() {
        const shouldCancel = matchingGrant && !onlineEnded
        ownsAttempt = false
        if (shouldCancel)
            controller.cancelOnlineSession()
    }

    onOpened: actionButton.forceActiveFocus(Qt.TabFocusReason)
    onAboutToHide: if (!streaming) endAttempt()
    onClosed: {
        if (!streaming) {
            if (returnFocus && returnFocus.visible)
                returnFocus.forceActiveFocus(Qt.TabFocusReason)
            returnFocus = null
        }
    }

    function launch(appId, appName) {
        if (!showApps || streaming || !appId || navigationStack.busy)
            return
        localError = ""
        // Resolve before asking C++ for a heavyweight, unstarted Session.
        const segue = Qt.createComponent(streamSegueUrl)
        if (segue.status !== Component.Ready) {
            localError = qsTr("Could not open the stream. Try the app again.")
            return
        }
        const session = controller.createNativeStream(appId)
        if (!session) {
            localError = qsTr("Could not open the stream. Try the app again.")
            return
        }
        streaming = true
        // Pushing a Component lets StackView own and delete the segue. Pushing
        // an already-created Item leaves that Item behind on every launch.
        const item = navigationStack.push(segue, { appName: appName, session: session,
                                                   onlineFinished: finished })
        if (!item) {
            controller.discardUnstartedNativeStream(session)
            streaming = false
            localError = qsTr("Could not open the stream. Try the app again.")
            return
        }
        close()
    }

    function finished() {
        endAttempt()
        streaming = false
        returnFocus = null
    }

    function blockerText(code) {
        switch (code) {
        case "": return ""
        case "manifest_missing": return qsTr("Online setup is missing. Check the online data folder in Account overview, or ask your administrator to set up this installation.")
        case "manifest_invalid": return qsTr("Online setup could not be verified. Ask your administrator to check this installation.")
        case "transport_unavailable": return qsTr("This Moonlight build does not include the online transport. Repair the installation or use a build that supports online connections.")
        case "transport_abi_mismatch": return qsTr("The bundled online transport is incompatible with this Moonlight build. Reinstall Moonlight from a complete package.")
        case "identity_unavailable": return qsTr("Sign in to the account used to set up online mode on this PC.")
        case "origin_mismatch": return qsTr("Sign in to the service address configured for this installation.")
        case "http_consent_required": return qsTr("Sign in again and explicitly confirm this exact HTTP address before connecting.")
        case "transport_bootstrap_https_required": return qsTr("Automatic online connections require an HTTPS Kanade address. Sign in again using HTTPS; a private network alone does not replace HTTPS.")
        case "peer_key_unavailable": return qsTr("This device does not match the online setup. Refresh Devices or ask your administrator to check the host setup.")
        case "session_busy": return qsTr("An online session is still running or closing. Wait and try again.")
        default: return qsTr("This installation does not support the online connection. Check Account overview for setup details.")
        }
    }

    function transportErrorText(code) {
        switch (code) {
        case "transport_endpoint_timeout": return qsTr("Sunshine did not publish its online address in time. Check that Sunshine and online mode are running on the host, then try again.")
        case "transport_endpoint_invalid": return qsTr("Moonlight could not verify the host’s online address. Update Moonlight and Sunshine, then try again.")
        case "transport_route_unavailable": return qsTr("Moonlight could not find a route to the host. Put both devices on the same LAN or on a reachable private overlay network, then try again.")
        case "transport_open_failed": return qsTr("Moonlight could not open its bundled online transport. Try again using a complete Moonlight installation.")
        case "transport_deadline_expired": return qsTr("The online transport timed out. Check that Sunshine and online mode are running, then try again.")
        case "transport_unverified":
        case "transport_protocol_error": return qsTr("Moonlight could not verify the online transport. Update both Moonlight and Sunshine and try again.")
        case "transport_unavailable":
        case "transport_bootstrap_https_required":
        case "transport_abi_mismatch": return blockerText(code)
        default: return ""
        }
    }

    function statusText() {
        if (localError)
            return localError
        if (ownsAttempt && onlineEnded) {
            const transportError = transportErrorText(controller.onlineErrorCode)
            if (transportError)
                return transportError
            switch (controller.onlineStopReason) {
            case "grant_revoked": return qsTr("Access to this device was removed. Ask the host for a new device code.")
            case "offer_expired": return qsTr("The host did not answer in time. Check that Sunshine and its online mode are running.")
            case "lease_expired": return qsTr("The online session expired. Try connecting again.")
            }
            if (controller.onlineErrorCode === "http_consent_required")
                return blockerText(controller.onlineErrorCode)
            return onlineState === "closing" ? qsTr("Ending the online session…")
                                       : qsTr("The online session ended. Check that the host is online and try again.")
        }
        if (matchingGrant && controller.onlineReady) {
            if (showPin)
                return qsTr("Enter this one-time PIN in Sunshine on the host to finish pairing.")
            if (nativeState === "pinRejected")
                return qsTr("Sunshine rejected the PIN. Try pairing again.")
            if (nativeState === "failed") {
                if (controller.nativeErrorCode === "host_version_unpinned")
                    return qsTr("The host version is missing from online setup. Ask your administrator to check it.")
                return appsRequested ? qsTr("Could not load the host’s apps. Try again.")
                                     : qsTr("Could not pair with Sunshine. Check the host and try again.")
            }
            if (nativeState === "unavailable" || nativeState === "stopped")
                return qsTr("Sunshine could not be reached over this online path. Close and reconnect.")
            if (showApps)
                return controller.nativeApps.length ? qsTr("Choose an app to start streaming.")
                                                     : qsTr("Sunshine returned no apps. Add an app on the host and try again.")
            if (nativeState === "loadingApps" || nativeState === "paired")
                return qsTr("Loading apps from Sunshine…")
            return qsTr("Checking Sunshine pairing…")
        }
        if (onlineState === "offering" || onlineState === "awaiting_peer")
            return qsTr("Waiting for the host…")
        if (onlineState === "activating" || onlineState === "active")
            return qsTr("Opening the online path…")
        return qsTr("Requesting an online session…")
    }

    background: Rectangle {
        color: Theme.surface
        border.color: Theme.lineStrong
    }
    Overlay.modal: Rectangle { color: Qt.rgba(Theme.ink.r, Theme.ink.g, Theme.ink.b, 0.66) }

    contentItem: ColumnLayout {
        spacing: Theme.spaceMd
        Keys.onBackPressed: connection.close()

        MicroLabel { text: qsTr("ONLINE CONNECTION"); color: Theme.accent }

        Label {
            Layout.fillWidth: true
            text: connection.hostName
            textFormat: Text.PlainText
            color: Theme.text
            font.family: Theme.fontSans
            font.pointSize: Theme.fontHeroTitle
            elide: Text.ElideRight
        }

        Label {
            objectName: "kanadeConnectionStatus"
            Layout.fillWidth: true
            text: connection.statusText()
            textFormat: Text.PlainText
            color: connection.localError || connection.onlineEnded || connection.retryNative
                   ? Theme.danger : Theme.textDim
            font.family: Theme.fontSans
            wrapMode: Text.Wrap
        }

        HardProgress {
            Layout.fillWidth: true
            visible: connection.pending && !connection.showPin
            running: visible
        }

        Label {
            objectName: "kanadeConnectionPin"
            Layout.fillWidth: true
            visible: connection.showPin
            text: visible ? connection.controller.nativePin : ""
            textFormat: Text.PlainText
            color: Theme.accent
            font.family: Theme.fontMono
            font.pointSize: Theme.fontHeroTitle
            font.weight: Font.Bold
        }

        SettingsScrollArea {
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(appList.implicitHeight + Theme.spaceMd,
                                             Math.max(64, connection.parent ? connection.parent.height * 0.36 : 64))
            visible: connection.showApps && connection.controller.nativeApps.length > 0

            Column {
                id: appList
                width: parent.width - Theme.spaceMd
                spacing: Theme.spaceXs

                Repeater {
                    model: connection.showApps ? connection.controller.nativeApps : []
                    delegate: HardButton {
                        objectName: "kanadeStreamApp"
                        width: parent.width
                        text: modelData.name || qsTr("Unnamed app")
                        enabled: !connection.streaming && !connection.navigationStack.busy
                        contentItem: Label {
                            text: parent.text
                            textFormat: Text.PlainText
                            color: Theme.text
                            elide: Text.ElideRight
                            verticalAlignment: Text.AlignVCenter
                        }
                        onClicked: if (modelData.appId !== undefined && modelData.appId !== null)
                                       connection.launch(String(modelData.appId), text)
                        Keys.onReturnPressed: clicked()
                        Keys.onEnterPressed: clicked()
                        Keys.onUpPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.TabFocusReason)
                        Keys.onDownPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Item { Layout.fillWidth: true }
            HardButton {
                objectName: "kanadeConnectionRetry"
                text: qsTr("Try again")
                primary: true
                visible: connection.retryNative || (!connection.showApps &&
                         (connection.localError !== "" || connection.onlineEnded))
                enabled: connection.onlineState !== "closing"
                onClicked: connection.retry()
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                Keys.onRightPressed: actionButton.forceActiveFocus(Qt.TabFocusReason)
            }
            HardButton {
                id: actionButton
                objectName: "kanadeConnectionClose"
                text: connection.ownsAttempt && !connection.onlineEnded ? qsTr("Cancel") : qsTr("Close")
                onClicked: connection.close()
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                Keys.onLeftPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.TabFocusReason)
                Keys.onUpPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.TabFocusReason)
            }
        }
    }
}
