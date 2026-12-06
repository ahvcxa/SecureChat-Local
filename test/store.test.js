'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createMessageStore } = require('../store.js');
const { startCleanupJob } = require('../cleanup.js');
const dbFacade = require('../db.js');

test('store: inserts serialized payloads and preserves order', () => {
    const store = createMessageStore();
    const r1 = store.insertMessage('sock-1', 'Alice', JSON.stringify({ v: 1, ciphertext: 'abc', iv: 'def' }));
    const r2 = store.insertMessage('sock-2', 'Bob', JSON.stringify({ v: 1, ciphertext: 'ghi', iv: 'jkl' }));

    assert.equal(r1.lastInsertRowid, 1);
    assert.equal(r2.lastInsertRowid, 2);
    assert.equal(store.count(), 2);

    const all = store.getAllMessages();
    assert.equal(all.length, 2);
    assert.equal(all[0].nickname, 'Alice');
    assert.equal(all[1].nickname, 'Bob');
});

test('store: rejects non-string payloads (prevents better-sqlite3 object crash regression)', () => {
    const store = createMessageStore();
    assert.throws(() => store.insertMessage('sock-1', 'Alice', { ciphertext: 'abc', iv: 'def' }), TypeError);
    assert.throws(() => store.insertMessage('sock-1', 'Alice', ''), TypeError);
});

test('store: deletes last message and all messages by sender or normalized nickname after reconnect', () => {
    const store = createMessageStore();
    store.insertMessage('old-sock-1', 'Alice', '{"v":1,"ciphertext":"1","iv":"a"}');
    store.insertMessage('sock-2', 'Bob', '{"v":1,"ciphertext":"2","iv":"b"}');
    store.insertMessage('new-sock-1', 'Alice', '{"v":1,"ciphertext":"3","iv":"c"}');

    const delLast = store.deleteLastMessageBySender('new-sock-1', 'alice');
    assert.equal(delLast.changes, 1);
    assert.equal(delLast.deletedId, 3);
    assert.equal(store.count(), 2);

    const delMine = store.deleteMessagesBySender('new-sock-1', 'alice');
    assert.equal(delMine.changes, 1);
    assert.equal(store.count(), 1);
    assert.equal(store.getAllMessages()[0].sender_id, 'sock-2');

    const delAll = store.deleteAllMessages();
    assert.equal(delAll.changes, 1);
    assert.equal(store.count(), 0);
});

test('store: enforces maxMessages FIFO cap and deleteOldMessages age pruning', () => {
    const store = createMessageStore({ maxMessages: 2 });
    store.insertMessage('s1', 'A', '{"v":1,"ciphertext":"1","iv":"a"}');
    store.insertMessage('s1', 'A', '{"v":1,"ciphertext":"2","iv":"b"}');
    store.insertMessage('s1', 'A', '{"v":1,"ciphertext":"3","iv":"c"}');

    const all = store.getAllMessages();
    assert.equal(all.length, 2);
    assert.equal(all[0].id, 2);
    assert.equal(all[1].id, 3);

    // Negative maxAgeMs makes cutoff in the future, pruning all entries
    const pruned = store.deleteOldMessages(-1000);
    assert.equal(pruned.changes, 2);
    assert.equal(store.count(), 0);
});

test('cleanup & db facade: starts/stops cleanly and delegates to ephemeral store', () => {
    dbFacade.deleteAllMessages();
    dbFacade.insertMessage('s1', 'Test', '{"v":1,"ciphertext":"x","iv":"y"}');
    assert.equal(dbFacade.count(), 1);

    const job = startCleanupJob(dbFacade, 60_000, { quiet: true });
    job.stop();
    dbFacade.deleteAllMessages();
    assert.equal(dbFacade.count(), 0);
});
