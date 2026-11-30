"""Source wiring checks; the companion checklist exercises the Qt UI and mDNS."""

from pathlib import Path
import re
import unittest


APP = Path(__file__).resolve().parents[2] / "app"


def read(path):
    return (APP / path).read_text(encoding="utf-8")


class HomeDevicesTest(unittest.TestCase):
    def test_lan_browser_has_one_manual_entry_and_a_deadline(self):
        manager = read("backend/computermanager.cpp")
        startup, refresh = manager.split("void ComputerManager::refreshLan()", 1)
        refresh, cleanup = refresh.split("void ComputerManager::stopLanDiscovery()", 1)
        self.assertNotIn("new QMdnsEngine::Browser", startup)
        self.assertEqual(manager.count("new QMdnsEngine::Browser"), 1)
        self.assertIn("if (lanDiscoveryActive())", refresh)
        self.assertIn("refreshNow()", refresh)
        self.assertIn("m_LanDiscoveryTimer.setSingleShot(true)", manager)
        self.assertRegex(refresh, r"m_LanDiscoveryTimer\.start\([1-9][0-9]{0,3}\)")
        self.assertIn("m_PendingResolution.clear()", cleanup)
        self.assertIn("m_MdnsServer.reset()", cleanup)
        self.assertNotIn("enableMdns", read("settings/streamingpreferences.cpp"))

    def test_toolbar_refresh_is_independent_of_results(self):
        toolbar = read("gui/main.qml").split("id: refreshLanButton", 1)[1]
        toolbar = toolbar.split("id: addPcButton", 1)[0]
        self.assertIn("visible: stackView.currentItem instanceof PcView", toolbar)
        self.assertIn("onClicked: ComputerManager.refreshLan()", toolbar)
        self.assertIn("StandardKey.Refresh", toolbar)
        self.assertNotIn(".count", toolbar)

    def test_home_shares_account_snapshot_and_native_lan_stays_separate(self):
        home = read("gui/PcView.qml")
        self.assertIn("KanadeController.authenticated ? KanadeController.devices : []", home)
        self.assertIn("canStartOnlineSessionForGrant(row.grantId, row.hostId)", home)
        self.assertIn("startRequestedGrantId: row.grantId", home)
        self.assertIn("startRequestedHostId: row.hostId", home)
        self.assertIn("model: computerModel", home)
        cards = home.split("id: onlineCards", 1)[1].split("model: computerModel", 1)[0]
        self.assertNotRegex(cards, re.compile(r"computerModel\.|ComputerManager\.addNewHost"))
        self.assertIn("textFormat: Text.PlainText", cards)


if __name__ == "__main__":
    unittest.main()
