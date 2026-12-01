import QtQml.Models
ListModel {
    signal pairingCompleted(var error)
    signal connectionTestCompleted(var result)
    function initialize(manager) {}
}
