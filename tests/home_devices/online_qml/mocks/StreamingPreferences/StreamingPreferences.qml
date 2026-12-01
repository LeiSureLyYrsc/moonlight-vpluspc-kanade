pragma Singleton
import QtQml
QtObject {
    enum Source { BGS_NONE, BGS_LOCAL, BGS_PHOTOGRAPHY, BGS_ANIME }
    property int backgroundSource: 0
    property bool backgroundSetupCompleted: true
    property int backgroundOverlayOpacity: 0
    signal backgroundConfigurationChanged()
}
