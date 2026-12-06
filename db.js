/**
 * db.js
 * Backwards-compatible ephemeral storage facade delegating to store.js.
 */

'use strict';

const { createMessageStore } = require('./store.js');

const defaultStore = createMessageStore();

module.exports = {
    store: defaultStore,
    createMessageStore,
    insertMessage: defaultStore.insertMessage,
    getAllMessages: defaultStore.getAllMessages,
    deleteOldMessages: defaultStore.deleteOldMessages,
    deleteAllMessages: defaultStore.deleteAllMessages,
    deleteMessagesBySender: defaultStore.deleteMessagesBySender,
    deleteLastMessageBySender: defaultStore.deleteLastMessageBySender,
    count: defaultStore.count,
};
