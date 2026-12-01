import QtQuick
import QtQuick.Controls

Item {
    property string appName
    property var session
    property var onlineFinished
    function finish() {
        onlineFinished()
        StackView.view.pop(StackView.Immediate)
    }
}
