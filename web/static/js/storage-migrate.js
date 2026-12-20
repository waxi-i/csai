/*
 * One-time migration of browser storage keys renamed by the csai rebrand.
 *
 * Older builds stored every key under the "cyberstrike-" prefix. This script
 * copies each legacy key to its "csai-" counterpart (without overwriting a
 * value that already exists under the new name) and then removes the legacy
 * key. It must be loaded synchronously before any script reads storage.
 */
(function () {
    'use strict';
    var LEGACY_PREFIX = 'cyberstrike-';
    var PREFIX = 'csai-';
    var stores = [window.localStorage, window.sessionStorage];

    function migrate(store) {
        var legacyKeys = [];
        for (var i = 0; i < store.length; i++) {
            var key = store.key(i);
            if (key && key.indexOf(LEGACY_PREFIX) === 0) {
                legacyKeys.push(key);
            }
        }
        legacyKeys.forEach(function (legacyKey) {
            var target = PREFIX + legacyKey.slice(LEGACY_PREFIX.length);
            if (store.getItem(target) === null) {
                store.setItem(target, store.getItem(legacyKey));
            }
            store.removeItem(legacyKey);
        });
    }

    stores.forEach(function (store) {
        try {
            if (store) {
                migrate(store);
            }
        } catch (e) {
            /* storage disabled or blocked: nothing to migrate */
        }
    });
})();
