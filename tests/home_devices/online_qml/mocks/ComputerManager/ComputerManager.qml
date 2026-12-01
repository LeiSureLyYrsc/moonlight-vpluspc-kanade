pragma Singleton
import QtQml
QtObject {
    property bool lanDiscoveryActive: false
    signal computerAddCompleted(bool success, bool blocked)
}
