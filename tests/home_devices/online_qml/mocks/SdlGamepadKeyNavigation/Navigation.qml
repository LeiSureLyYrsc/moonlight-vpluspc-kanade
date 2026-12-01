pragma Singleton
import QtQml
QtObject {
    function gamepadUiNavigationEnabled() { return false }
    function getConnectedGamepads() { return 0 }
    function setUiNavMode(mode) {}
    function faceButtonGlyph(index) { return "X" }
}
