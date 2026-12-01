# Computers page smoke test

1. With the legacy `mdns=true` setting and one saved PC, launch Moonlight, change focus, and return from a stream. Check with a packet capture that none of these actions starts `_nvstream._tcp.local` browsing. Saved-PC status checks are separate from discovery.
2. Click the toolbar refresh with an empty LAN section; repeat with a populated LAN section and with the keyboard refresh shortcut. Discovery should run for about seven seconds, without parallel scans on repeated clicks. A compatible LAN host should appear, existing hosts should refresh, and the refresh control should become available again.
3. Manually add a PC and connect to a previously paired LAN host. Verify that entering/leaving Settings or refreshing does not delete saved PCs, replace their certificates, or interrupt a stream.
4. Sign in and add a Kanade device. Verify it appears only under Online service devices. Select it on Computers, then separately use Online devices → Devices → Connect. Both should show the same connection dialog without navigating away. On unpaired hosts, enter Moonlight's PIN in Sunshine and select a real app from its list. Verify video/input, exit, then reconnect using the other entry. On an unavailable path, check the actionable error and retry; it must not fall back to LAN.
5. Revoke a grant from the portal while Computers is visible. Verify it disappears after the next snapshot refresh (up to about 30 seconds with a healthy service). Sign out, then sign in as another account: old devices must not remain visible or be connectable.
6. Check both English and Simplified Chinese. Use Tab/gamepad to reach Refresh and the online cards; verify the two headings and scroll behavior with a narrow window and many devices.

## QML interaction tests

From `moonlight-qt`, with Qt 6's `qmltestrunner` on PATH:

```sh
qmltestrunner -import tests/home_devices/online_qml/mocks -input tests/home_devices/online_qml
```

These tests click the production Computers and Devices components, exercise the shared dialog, and assert that a mock native `Session` reaches a stack-owned segue. They do not start Sunshine, check certificates, open the transport, or validate video/audio. Use the two-device smoke test above for real media evidence on the same LAN or a reachable private overlay network.
