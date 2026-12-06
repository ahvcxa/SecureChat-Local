/**
 * cleanup.js
 * Lightweight, non-blocking scheduled cleanup job for SecureChat Local.
 * Uses timer.unref() so background maintenance never prevents clean exit.
 */

'use strict';

const DEFAULT_CLEANUP_INTERVAL_MS = 60 * 60 * 1000;

function startCleanupJob(storeInstance, intervalMs = DEFAULT_CLEANUP_INTERVAL_MS, options = {}) {
    if (!storeInstance || typeof storeInstance.deleteOldMessages !== 'function') {
        throw new TypeError('storeInstance with deleteOldMessages() is required.');
    }

    const quiet = Boolean(options.quiet);
    const timer = setInterval(() => {
        try {
            const result = storeInstance.deleteOldMessages();
            if (!quiet && result && result.changes > 0) {
                console.log(`[cleanup] Removed ${result.changes} expired message(s).`);
            }
        } catch (err) {
            if (!quiet) {
                console.error('[cleanup] Failed to execute cleanup job:', err);
            }
        }
    }, intervalMs);

    if (typeof timer.unref === 'function') {
        timer.unref();
    }

    return {
        stop() {
            clearInterval(timer);
        },
    };
}

module.exports = { startCleanupJob };
