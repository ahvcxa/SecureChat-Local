'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { io: createClient } = require('socket.io-client');
const { createAppServer } = require('../server.js');
const { readPortArg, startWithPortFallback } = require('../scripts/launch.js');
const CryptoService = require('../public/crypto.js');

function emitAck(socket, event, ...args) {
    return new Promise((resolve) => {
        socket.emit(event, ...args, (res) => resolve(res));
    });
}

function waitForEvent(socket, event, timeoutMs = 3000) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Timed out waiting for ${event}`)), timeoutMs);
        socket.once(event, (data) => {
            clearTimeout(timer);
            resolve(data);
        });
    });
}

function connectSocket(url, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
        const client = createClient(url, {
            transports: ['websocket'],
            reconnection: false,
            forceNew: true,
            extraHeaders,
        });
        client.once('connect', () => resolve(client));
        client.once('connect_error', reject);
    });
}

test('integration: full 2-user zero-knowledge E2EE chat, invite, delete commands, and room-empty wipe', async () => {
    const appServer = createAppServer({ host: '127.0.0.1', port: 0, autoShutdown: false, quiet: true });
    const { port } = await appServer.start();
    const baseUrl = `http://127.0.0.1:${port}`;

    let clientA;
    let clientB;
    let clientC;

    try {
        // 1. Security headers & room-info
        const infoRes = await fetch(`${baseUrl}/api/room-info`);
        assert.equal(infoRes.status, 200);
        assert.match(infoRes.headers.get('content-security-policy') || '', /object-src 'none'/);
        assert.equal(infoRes.headers.get('x-frame-options'), 'DENY');
        const info = await infoRes.json();
        assert.equal(info.hasRoom, false);
        assert.equal(info.canShutdown, true);
        assert.ok(info.roomSalt);

        // 2. Peer A creates room with zero-knowledge authVerifier + roomSalt
        const roomSecret = 'gizli-oda-parolasi-99';
        const matA = await CryptoService.deriveSessionMaterial(roomSecret, info.roomSalt, { iterations: 10_000 });
        clientA = await connectSocket(baseUrl);

        // Non-string nickname object MUST NOT crash the server
        const badNickRes = await emitAck(clientA, 'join_room', {
            nickname: { toString: null, valueOf: null },
            authVerifier: matA.authVerifier,
            roomSalt: info.roomSalt,
        });
        assert.equal(badNickRes.success, false);
        assert.equal(badNickRes.code, 'INVALID_NICKNAME');

        // Stale roomSalt is rejected cleanly
        const staleSaltRes = await emitAck(clientA, 'join_room', {
            nickname: 'Deniz',
            authVerifier: matA.authVerifier,
            roomSalt: 'stale-salt-xyz',
        });
        assert.equal(staleSaltRes.success, false);
        assert.equal(staleSaltRes.code, 'STALE_SALT');

        const joinA = await emitAck(clientA, 'join_room', {
            nickname: 'Deniz',
            authVerifier: matA.authVerifier,
            roomSalt: info.roomSalt,
        });
        assert.equal(joinA.success, true);
        assert.equal(joinA.isCreator, true);
        assert.equal(joinA.nickname, 'Deniz');

        // 3. Peer A sends an encrypted message before Peer B arrives
        const msg1Enc = await CryptoService.encryptMessage('İlk mesaj (geçmişten gelecek)', matA);
        const send1 = await emitAck(clientA, 'send_message', JSON.stringify(msg1Enc));
        assert.equal(send1.success, true);
        assert.equal(send1.id, 1);

        // 4. Unauthenticated Peer B trying Peer A's nickname with wrong password gets INVALID_PASSWORD (no nickname enumeration!)
        const wrongMat = await CryptoService.deriveSessionMaterial('yanlis-parola', info.roomSalt, { iterations: 10_000 });
        clientB = await connectSocket(baseUrl);
        const badJoin = await emitAck(clientB, 'join_room', {
            nickname: 'Deniz',
            authVerifier: wrongMat.authVerifier,
            roomSalt: info.roomSalt,
        });
        assert.equal(badJoin.success, false);
        assert.equal(badJoin.code, 'INVALID_PASSWORD');

        // 5. Peer A creates single-use invite; Peer B joins with invite + derived verifier
        const invRes = await emitAck(clientA, 'create_invite');
        assert.equal(invRes.success, true);

        const matB = await CryptoService.deriveSessionMaterial(roomSecret, info.roomSalt, { iterations: 10_000 });
        const joinB = await emitAck(clientB, 'join_room_with_invite', {
            token: invRes.token,
            nickname: 'Ege',
            authVerifier: matB.authVerifier,
            roomSalt: info.roomSalt,
        });
        assert.equal(joinB.success, true);
        assert.equal(joinB.participants.length, 2);
        assert.equal(joinB.messages.length, 1);

        const decryptedHistory = await CryptoService.decryptMessage(joinB.messages[0].payload, null, matB);
        assert.equal(decryptedHistory, 'İlk mesaj (geçmişten gelecek)');

        // 6. Third user is rejected & used invite is rejected
        clientC = await connectSocket(baseUrl);
        const fullJoin = await emitAck(clientC, 'join_room', {
            nickname: 'Can',
            authVerifier: matB.authVerifier,
            roomSalt: info.roomSalt,
        });
        assert.equal(fullJoin.success, false);
        assert.equal(fullJoin.code, 'ROOM_FULL');

        const reusedInvite = await emitAck(clientC, 'join_room_with_invite', {
            token: invRes.token,
            nickname: 'Can',
            authVerifier: matB.authVerifier,
            roomSalt: info.roomSalt,
        });
        assert.equal(reusedInvite.success, false);
        assert.equal(reusedInvite.code, 'INVITE_USED');

        // 7. Live encrypted message exchange A -> B
        const incomingPromise = waitForEvent(clientB, 'receive_message');
        const msg2Enc = await CryptoService.encryptMessage('Canlı şifreli mesaj ✨', matA);
        const send2 = await emitAck(clientA, 'send_message', JSON.stringify(msg2Enc));
        assert.equal(send2.success, true);

        const received = await incomingPromise;
        const decryptedLive = await CryptoService.decryptMessage(received.payload, null, matB);
        assert.equal(decryptedLive, 'Canlı şifreli mesaj ✨');

        // 8. Delete last message & delete my messages
        const lastDelNotif = waitForEvent(clientB, 'last_message_deleted');
        const delLast = await emitAck(clientA, 'delete_last_message');
        assert.equal(delLast.success, true);
        assert.equal(delLast.deletedId, send2.id);
        await lastDelNotif;

        const msg3Enc = await CryptoService.encryptMessage('Ege mesajı', matB);
        await emitAck(clientB, 'send_message', JSON.stringify(msg3Enc));

        const delMineNotif = waitForEvent(clientB, 'messages_deleted');
        const delMine = await emitAck(clientA, 'delete_my_messages');
        assert.equal(delMine.success, true);
        assert.equal(delMine.deleted, 1);
        await delMineNotif;
        assert.equal(appServer.store.count(), 1);

        // 9. Unauthorized respond_delete_all rejected
        const forgedDeleteAll = await emitAck(clientB, 'respond_delete_all', { accepted: true });
        assert.equal(forgedDeleteAll.success, false);
        assert.equal(appServer.store.count(), 1);

        // 10. Mutual /deleteall request + simultaneous duplicate rejection + approval
        const reqEvent = waitForEvent(clientB, 'delete_all_request');
        const reqAck = await emitAck(clientA, 'request_delete_all');
        assert.equal(reqAck.success, true);
        await reqEvent;

        const dupReq = await emitAck(clientB, 'request_delete_all');
        assert.equal(dupReq.success, false);
        assert.equal(dupReq.code, 'ALREADY_PENDING');

        const allClearedA = waitForEvent(clientA, 'all_messages_deleted');
        const allClearedB = waitForEvent(clientB, 'all_messages_deleted');
        const approveAck = await emitAck(clientB, 'respond_delete_all', { accepted: true });
        assert.equal(approveAck.success, true);
        await Promise.all([allClearedA, allClearedB]);
        assert.equal(appServer.store.count(), 0);

        // 11. Room resets salt & auth when both leave
        const saltBefore = appServer.getState().roomSalt;
        clientA.emit('quit_room');
        clientB.emit('quit_room');
        await new Promise((r) => setTimeout(r, 80));

        const stateAfter = appServer.getState();
        assert.equal(stateAfter.hasRoom, false);
        assert.notEqual(stateAfter.roomSalt, saltBefore);
    } finally {
        if (clientA) clientA.disconnect();
        if (clientB) clientB.disconnect();
        if (clientC) clientC.disconnect();
        await appServer.shutdown('test-cleanup');
    }
});

test('security: rejects cross-origin WebSocket, proxied shutdown attempts, and enforces IP rate limit across reconnects', async () => {
    const appServer = createAppServer({ host: '127.0.0.1', port: 0, autoShutdown: false, quiet: true });
    const { port, shutdownToken } = await appServer.start();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        // 1. Cross-origin WebSocket connection rejected (blocks CSWSH)
        await assert.rejects(() => connectSocket(baseUrl, { Origin: 'https://evil.example' }));

        // 2. Proxied request cannot see shutdownToken or call /api/shutdown
        const proxiedInfo = await fetch(`${baseUrl}/api/room-info`, {
            headers: { 'X-Forwarded-For': '203.0.113.10' },
        });
        const proxiedJson = await proxiedInfo.json();
        assert.equal(proxiedJson.canShutdown, false);
        assert.equal(proxiedJson.shutdownToken, null);

        const proxiedShutdown = await fetch(`${baseUrl}/api/shutdown`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Forwarded-For': '203.0.113.10',
                'X-Shutdown-Token': shutdownToken,
            },
            body: JSON.stringify({ token: shutdownToken }),
        });
        assert.equal(proxiedShutdown.status, 403);

        // 3. IP-scoped auth rate limit persists across fresh socket reconnects
        const info = await (await fetch(`${baseUrl}/api/room-info`)).json();
        let rateLimited = false;
        for (let i = 0; i < 12; i++) {
            const sock = await connectSocket(baseUrl);
            const res = await emitAck(sock, 'join_room', {
                nickname: '',
                authVerifier: 'invalid',
                roomSalt: info.roomSalt,
            });
            sock.disconnect();
            if (res.code === 'RATE_LIMITED') {
                rateLimited = true;
                break;
            }
        }
        assert.equal(rateLimited, true);
    } finally {
        await appServer.shutdown('security-test-cleanup');
    }
});

test('integration: auto-shutdown fires cleanly after last browser socket disconnects', async () => {
    let shutdownCalls = 0;
    let shutdownReason = null;
    const appServer = createAppServer({
        host: '127.0.0.1',
        port: 0,
        autoShutdown: true,
        shutdownGraceMs: 120,
        quiet: true,
        onShutdown: (reason) => {
            shutdownCalls++;
            shutdownReason = reason;
        },
    });

    const { port } = await appServer.start();
    const client = await connectSocket(`http://127.0.0.1:${port}`);
    assert.equal(appServer.getState().activeSocketCount, 1);

    client.disconnect();

    await new Promise((resolve) => setTimeout(resolve, 320));
    assert.equal(shutdownReason, 'all-clients-closed');
    assert.equal(shutdownCalls, 1);
    assert.equal(appServer.server.listening, false);
});

test('integration: localhost shutdown endpoint validates token and stops server cleanly', async () => {
    let shutdownReason = null;
    const appServer = createAppServer({
        host: '127.0.0.1',
        port: 0,
        autoShutdown: false,
        quiet: true,
        onShutdown: (reason) => {
            shutdownReason = reason;
        },
    });

    const { port, shutdownToken } = await appServer.start();
    const baseUrl = `http://127.0.0.1:${port}`;

    const badRes = await fetch(`${baseUrl}/api/shutdown`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: 'wrong-token' }),
    });
    assert.equal(badRes.status, 403);

    const goodRes = await fetch(`${baseUrl}/api/shutdown`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Shutdown-Token': shutdownToken },
        body: JSON.stringify({ token: shutdownToken }),
    });
    assert.equal(goodRes.status, 200);

    await new Promise((resolve) => setTimeout(resolve, 180));
    assert.equal(shutdownReason, 'api-shutdown');
    assert.equal(appServer.server.listening, false);
});

test('launcher: parses --port flags safely and falls back cleanly on EADDRINUSE', async () => {
    assert.equal(readPortArg(['--port', '4123'], undefined), 4123);
    assert.equal(readPortArg(['--port=4567'], undefined), 4567);
    assert.equal(readPortArg([], 'invalid'), 3000);

    const first = createAppServer({ host: '127.0.0.1', port: 0, autoShutdown: false, quiet: true });
    const { port: busyPort } = await first.start();
    let second = null;
    try {
        const started = await startWithPortFallback('127.0.0.1', busyPort, false, null, 5);
        second = started.appInstance;
        assert.notEqual(started.port, busyPort);
        assert.equal(started.port, busyPort + 1);
    } finally {
        if (second) await second.shutdown('launcher-test');
        await first.shutdown('launcher-test');
    }
});
