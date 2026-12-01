import QtQml
QtObject {
    signal backgroundReady(string filePath)
    signal backgroundError(string errorMessage)
    signal backgroundBusy()
    signal saveCompleted(bool success, string message)
    function cancelBackgroundFetch() {}
}
