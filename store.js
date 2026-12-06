/**
 * store.js
 * Ephemeral in-memory message store for SecureChat Local.
 *
 * Keeps zero plaintext or ciphertext artifacts on disk and avoids native C++
 * compilation requirements (such as better-sqlite3) across Windows and Linux.
 */

'use strict';

const DEFAULT_MAX_MESSAGES = 1000;
const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000;

function createMessageStore(options = {}) {
    const maxMessages = Number.isInteger(options.maxMessages) && options.maxMessages > 0
        ? options.maxMessages
        : DEFAULT_MAX_MESSAGES;

    let messages = [];
    let nextId = 1;

    function insertMessage(senderId, nickname, payload) {
        if (typeof senderId !== 'string' || senderId.length === 0) {
            throw new TypeError('senderId must be a non-empty string.');
        }
        if (typeof payload !== 'string' || payload.length === 0) {
            throw new TypeError('payload must be a serialized JSON string.');
        }

        const safeNick = typeof nickname === 'string' && nickname.trim().length > 0
            ? nickname.trim().slice(0, 20)
            : 'Anonymous';

        const record = {
            id: nextId++,
            sender_id: senderId,
            nickname: safeNick,
            payload,
            timestamp: new Date().toISOString(),
        };

        messages.push(record);
        if (messages.length > maxMessages) {
            messages.splice(0, messages.length - maxMessages);
        }

        return {
            lastInsertRowid: record.id,
            changes: 1,
            record: { ...record },
        };
    }

    function getAllMessages() {
        return messages.map((msg) => ({ ...msg }));
    }

    function deleteOldMessages(maxAgeMs = DEFAULT_MAX_AGE_MS) {
        const cutoff = Date.now() - maxAgeMs;
        const before = messages.length;
        messages = messages.filter((msg) => {
            const ts = Date.parse(msg.timestamp);
            return Number.isNaN(ts) || ts >= cutoff;
        });
        return { changes: before - messages.length };
    }

    function deleteAllMessages() {
        const changes = messages.length;
        messages.length = 0;
        return { changes };
    }

    function deleteMessagesBySender(senderId, normalizedNickname = null) {
        const before = messages.length;
        messages = messages.filter((msg) => {
            if (msg.sender_id === senderId) return false;
            if (normalizedNickname && msg.nickname.toLowerCase() === normalizedNickname) return false;
            return true;
        });
        return { changes: before - messages.length };
    }

    function deleteLastMessageBySender(senderId, normalizedNickname = null) {
        for (let i = messages.length - 1; i >= 0; i--) {
            const msg = messages[i];
            const matchesSender = msg.sender_id === senderId ||
                (normalizedNickname && msg.nickname.toLowerCase() === normalizedNickname);
            if (matchesSender) {
                const [removed] = messages.splice(i, 1);
                return { changes: 1, deletedId: removed.id };
            }
        }
        return { changes: 0, deletedId: null };
    }

    function count() {
        return messages.length;
    }

    return {
        insertMessage,
        getAllMessages,
        deleteOldMessages,
        deleteAllMessages,
        deleteMessagesBySender,
        deleteLastMessageBySender,
        count,
    };
}

module.exports = { createMessageStore };
