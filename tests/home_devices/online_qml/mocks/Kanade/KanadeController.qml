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
    property int loginCount: 0
    property string lastLoginAddress: ""
    property string confirmedHttpAddress: ""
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
        loginCount = 0
        lastLoginAddress = ""
        confirmedHttpAddress = ""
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
        if (grant !== "grant-1" || host !== "host-1")
            return "peer_key_unavailable"
        return blocker || (origin.indexOf("http://") === 0 &&
                           confirmedHttpAddress !== httpLoginConsentAddress(origin) ? "http_consent_required" : "")
    }
    function httpLoginConsentAddress(url) {
        const match = /^http:\/\/([a-z0-9.-]+)(?::([1-9][0-9]*))?\/?$/i.exec(url)
        return match ? "http://" + match[1].toLowerCase() + ":" + (match[2] || "80") : ""
    }
    function startBrowserLogin(url, confirmed) {
        loginCount++
        lastLoginAddress = url
        confirmedHttpAddress = confirmed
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
