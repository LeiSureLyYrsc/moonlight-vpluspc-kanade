pragma Singleton
import QtQml

QtObject {
    property bool authenticated: true
    property bool supported: true
    property bool onlineSupported: true
    property bool busy: false
    property bool authorizing: false
    property string pairState: ""
    property string errorCode: ""
    property string origin: "https://kanade.example"
    property string authorizationCode: ""
    property string runtimeConfigurationStatus: "configured"
    property string runtimeDirectory: ""
    property bool runtimeDirectoryEditable: false
    property var devices: [{ grantId: "grant-1", hostId: "host-1", name: "Test host",
                             nativePairing: "unknown", connectionState: "idle", presence: "online" }]
    property string blocker: ""
    property string onlineState: "idle"
    readonly property string onlineGrantId: lastGrant
    property string onlineStopReason: ""
    property string onlineErrorCode: ""
    property bool onlineReady: false
    property string nativePairingState: "unavailable"
    property string nativeErrorCode: ""
    property string nativePin: ""
    property bool nativeBusy: false
    property var nativeApps: []
    property string lastGrant: ""
    property string lastHost: ""
    property string lastApp: ""
    property int startCount: 0
    property int cancelCount: 0
    property int pairCount: 0
    property int refreshCount: 0
    property QtObject fixtureSession: QtObject {}
    signal onlineChanged()
    signal nativeChanged()

    function reset() {
        authenticated = true
        origin = "https://kanade.example"
        pairState = ""
        devices = [{ grantId: "grant-1", hostId: "host-1", name: "Test host",
                     nativePairing: "unknown", connectionState: "idle", presence: "online" }]
        blocker = ""
        lastGrant = ""
        lastHost = ""
        lastApp = ""
        startCount = 0
        cancelCount = 0
        pairCount = 0
        refreshCount = 0
        onlineState = "idle"
        onlineStopReason = ""
        onlineErrorCode = ""
        onlineReady = false
        nativePairingState = "unavailable"
        nativeBusy = false
        nativeApps = []
        nativePin = ""
    }
    function onlineStartBlocker(grant, host) {
        return grant === "grant-1" && host === "host-1" ? blocker : "peer_key_unavailable"
    }
    function startOnlineSessionForGrant(grant, host) {
        lastGrant = grant
        lastHost = host
        startCount++
        onlineErrorCode = ""
        onlineState = "offering"
        onlineChanged()
    }
    function failOnline(code) {
        onlineErrorCode = code
        onlineState = "failed"
        onlineChanged()
    }
    function makeReady(needsPin) {
        onlineState = "active"
        nativePairingState = needsPin ? "idle" : "paired"
        onlineReady = true
        onlineChanged()
        nativeChanged()
    }
    function beginNativePairing() {
        pairCount++
        nativePairingState = "pairing"
        nativePin = "1234"
        nativeBusy = true
        nativeChanged()
    }
    function acceptPin() {
        nativePairingState = "paired"
        nativePin = ""
        nativeBusy = false
        nativeChanged()
    }
    function refreshNativeApps() {
        nativeApps = [{ appId: "desktop-id", name: "Desktop" }]
        nativePairingState = "appsReady"
        nativeChanged()
    }
    function createNativeStream(appId) {
        lastApp = appId
        return appId === "desktop-id" ? fixtureSession : null
    }
    function cancelOnlineSession() {
        cancelCount++
        onlineReady = false
        onlineState = "closed"
        onlineChanged()
    }
    function refreshDevices() { refreshCount++ }
    function disableCredentialDumps() {}
}
