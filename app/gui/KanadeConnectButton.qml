import QtQuick
import "theme"

HardButton {
    id: connectButton
    required property var device
    required property var connectionDialog
    text: qsTr("Connect")
    primary: true
    onClicked: if (connectionDialog) connectionDialog.connectTo(device, connectButton)
    Keys.onReturnPressed: clicked()
    Keys.onEnterPressed: clicked()
}
