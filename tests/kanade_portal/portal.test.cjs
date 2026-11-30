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

const consumeStart = qml.match(/^    function consumeRequestedStart\(\) \{[\s\S]*?^    \}/m)[0];

function startRequests(grantId, hostId, allowed) {
    const calls = [];
    const context = {
        startRequestedGrantId: grantId, startRequestedHostId: hostId,
        blockedGrantId: '', blockedHostId: '', updateRequestedStartBlocker() {},
        KanadeController: {
            canStartOnlineSessionForGrant: (...args) => { calls.push(['check', ...args]); return allowed; },
            startOnlineSessionForGrant: (...args) => { calls.push(['start', ...args]); },
        },
    };
    vm.runInNewContext(consumeStart + '; consumeRequestedStart(); consumeRequestedStart()', context);
    assert.equal(context.startRequestedGrantId, '');
    assert.equal(context.startRequestedHostId, '');
    return [calls, context.blockedGrantId, context.blockedHostId];
}

test('home connect intent is consumed once and requires both IDs and runtime approval', () => {
    assert.deepEqual(startRequests('grant', '', true), [[], '', '']);
    assert.deepEqual(startRequests('', '', true), [[], '', '']);
    assert.deepEqual(startRequests('grant', 'host', false), [[['check', 'grant', 'host']], 'grant', 'host']);
    assert.deepEqual(startRequests('grant', 'host', true),
        [[['check', 'grant', 'host'], ['start', 'grant', 'host']], '', '']);
});
