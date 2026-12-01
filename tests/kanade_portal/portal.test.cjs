// Run with node --test tests/kanade_portal/portal.test.cjs (no Qt build).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const qml = fs.readFileSync(path.join(__dirname, '../../app/gui/KanadeDevices.qml'), 'utf8');
const action = qml.match(/^    function openPortal\(\) \{[\s\S]*?^    \}/m)[0];

function click(authenticated, origin, success = true) {
    const opened = [];
    const error = { visible: false };
    vm.runInNewContext(action + '; openPortal()', {
        KanadeController: { authenticated, origin }, portalOpenError: error,
        Qt: { openUrlExternally: url => { opened.push(url); return success; } },
    });
    return { opened, error: error.visible };
}

test('only the authenticated service root reaches the external opener', () => {
    for (const origin of ['https://kanade.example', 'http://kanade.example:443']) {
        assert.deepEqual(click(true, origin), { opened: [origin + '/'], error: false });
        assert.deepEqual(click(false, origin).opened, []);
    }
    assert.deepEqual(click(true, '').opened, []);
});

test('a failed browser launch reports an error without retrying', () => {
    assert.deepEqual(click(true, 'https://kanade.example', false),
        { opened: ['https://kanade.example/'], error: true });
});

const dialog = fs.readFileSync(path.join(__dirname, '../../app/gui/KanadeConnectionDialog.qml'), 'utf8');
const connectTo = dialog.match(/^    function connectTo\(row, source\) \{[\s\S]*?^    \}/m)[0];
const begin = dialog.match(/^    function begin\(\) \{[\s\S]*?^    \}/m)[0];

function startRequests(grantId, hostId, blocker) {
    const calls = [];
    const context = {
        visible: false, opened: false, streaming: false, grantId: '', hostId: '',
        hostName: '', returnFocus: null, localError: '', ownsAttempt: false,
        pairRequested: false, appsRequested: false,
        row: { grantId, hostId, name: 'Test device', address: 'unused.example' },
        blockerText: code => code, scheduleAdvance() {},
        open() { context.visible = true; },
        controller: {
            onlineStartBlocker: (...args) => { calls.push(['check', ...args]); return blocker; },
            startOnlineSessionForGrant: (...args) => { calls.push(['start', ...args]); },
        },
    };
    vm.runInNewContext([connectTo, begin, 'connectTo(row, null); connectTo(row, null)'].join('\n'), context);
    return { calls, visible: context.visible, error: context.localError };
}

test('shared connect rejects incomplete IDs, explains blockers and starts an exact grant once', () => {
    assert.deepEqual(startRequests('grant', '', ''), { calls: [], visible: false, error: '' });
    assert.deepEqual(startRequests('', 'host', ''), { calls: [], visible: false, error: '' });
    assert.deepEqual(startRequests('grant', 'host', 'manifest_missing'),
        { calls: [['check', 'grant', 'host']], visible: true, error: 'manifest_missing' });
    assert.deepEqual(startRequests('grant', 'host', ''),
        { calls: [['check', 'grant', 'host'], ['start', 'grant', 'host']], visible: true, error: '' });
});
