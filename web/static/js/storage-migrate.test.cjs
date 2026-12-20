'use strict';
// Storage-key migration for the csai rebrand (see storage-migrate.js).
// Run: node web/static/js/storage-migrate.test.cjs
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function makeStorage(initial) {
    const map = new Map(Object.entries(initial));
    return {
        get length() { return map.size; },
        key: (i) => Array.from(map.keys())[i] ?? null,
        getItem: (k) => (map.has(k) ? map.get(k) : null),
        setItem: (k, v) => { map.set(k, String(v)); },
        removeItem: (k) => { map.delete(k); },
        dump: () => Object.fromEntries(map),
    };
}

function run(local, session) {
    const window = { localStorage: local, sessionStorage: session };
    vm.runInNewContext(
        fs.readFileSync(path.join(__dirname, 'storage-migrate.js'), 'utf8'),
        { window }
    );
}

let passed = 0;
function test(name, fn) {
    try { fn(); passed++; console.log(`ok - ${name}`); }
    catch (e) { console.error(`not ok - ${name}`); throw e; }
}

test('legacy keys are copied to the csai prefix and removed', () => {
    const local = makeStorage({
        'cyberstrike-auth': 'tok',
        'cyberstrike-theme': 'dark',
        'cyberstrike-chat-agent-mode': 'plan',
    });
    run(local, makeStorage({}));
    assert.deepEqual(local.dump(), {
        'csai-auth': 'tok',
        'csai-theme': 'dark',
        'csai-chat-agent-mode': 'plan',
    });
});

test('an existing current key is never overwritten', () => {
    const local = makeStorage({ 'cyberstrike-theme': 'dark', 'csai-theme': 'light' });
    run(local, makeStorage({}));
    assert.deepEqual(local.dump(), { 'csai-theme': 'light' });
});

test('unrelated keys are untouched and sessionStorage is migrated too', () => {
    const local = makeStorage({ i18nextLng: 'zh-CN', 'csai-chat-draft': 'x' });
    const session = makeStorage({ 'cyberstrike-chat-hitl': 'approval', other: '1' });
    run(local, session);
    assert.deepEqual(local.dump(), { i18nextLng: 'zh-CN', 'csai-chat-draft': 'x' });
    assert.deepEqual(session.dump(), { 'csai-chat-hitl': 'approval', other: '1' });
});

test('running twice is a no-op and a blocked storage does not throw', () => {
    const local = makeStorage({ 'cyberstrike-auth': 'tok' });
    run(local, makeStorage({}));
    run(local, makeStorage({}));
    assert.deepEqual(local.dump(), { 'csai-auth': 'tok' });

    const blocked = {
        get length() { throw new Error('SecurityError'); },
        key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {},
    };
    assert.doesNotThrow(() => run(blocked, undefined));
});

console.log(`\n${passed} passing`);
