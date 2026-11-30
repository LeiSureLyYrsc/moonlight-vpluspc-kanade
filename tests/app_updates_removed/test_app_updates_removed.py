"""Prevent the upstream application updater from being wired back in."""

from pathlib import Path
import unittest


APP = Path(__file__).resolve().parents[2] / "app"


class UpdatesRemovedTest(unittest.TestCase):
    def test_no_startup_ui_build_or_installer_hooks(self):
        paths = (
            "main.cpp", "app.pro", "resources.qrc", "gui/main.qml",
            "gui/settings/LegacySettingsPage.qml", "gui/settings/AboutSettingsPage.qml",
            "settings/streamingpreferences.cpp", "settings/streamingpreferences.h",
        )
        for path in paths:
            with self.subTest(path=path):
                source = (APP / path).read_text(encoding="utf-8").lower()
                self.assertNotRegex(source, r"autoupdatecheck|portableupdate|install-(portable|dmg)-update|tb-update\.svg")

        for path in (
            "backend/autoupdatechecker.cpp", "backend/autoupdatechecker.h",
            "backend/portableupdateinstaller.cpp", "backend/portableupdateinstaller.h",
            "deploy/windows/install-portable-update.ps1", "deploy/macos/install-dmg-update.sh",
        ):
            self.assertFalse((APP / path).exists(), path)

    def test_about_preserves_installed_version(self):
        about = (APP / "gui/settings/AboutSettingsPage.qml").read_text(encoding="utf-8")
        self.assertIn("qsTr(\"Version %1\").arg(SystemProperties.versionString)", about)


if __name__ == "__main__":
    unittest.main()
