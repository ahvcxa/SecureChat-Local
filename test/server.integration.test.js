'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { io: createClient } = require('socket.io-client');
const { createAppServer } = require('../server.js');
const { readPortArg, startWithPortFallback } = require('../scripts/launch.js');
const CryptoService = require('../public/crypto.js');

function rawHttpRequest(port, { method = 'GET', path = '/', headers = {}, body = null }) {
    return new Promise((resolve, reject) => {
        const req = http.request({ hostname: '127.0.0.1', port, method, path, headers }, (res) => {
            let data = '';
            res.on('data', (chunk) => { data += chunk; });
            res.on('end', () => {
                let json = null;
                try { json = JSON.parse(data); } catch { /* non-json */ }
                resolve({ status: res.statusCode, headers: res.headers, text: data, json });
            });
        });
        req.on('error', reject);
        if (body !== null) req.write(body);
        req.end();
    });
}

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

test('integration: passwordless ECDH room creation, single-use invite, live E2EE chat, delete commands, and wipe', async () => {
    const appServer = createAppServer({ host: '127.0.0.1', port: 0, autoShutdown: false, quiet: true });
    const { port } = await appServer.start();
    const baseUrl = `http://127.0.0.1:${port}`;

    let clientA;
    let clientB;
    let clientC;

    try {
        const infoRes = await fetch(`${baseUrl}/api/room-info`);
        assert.equal(infoRes.status, 200);
        assert.match(infoRes.headers.get('content-security-policy') || '', /object-src 'none'/);
        const info = await infoRes.json();
        assert.equal(info.mode, 'ecdh');
        assert.equal(info.hasRoom, false);
        assert.equal(info.isHost, true);

        const idA = await CryptoService.createEcdhIdentity();
        const idB = await CryptoService.createEcdhIdentity();
        const idC = await CryptoService.createEcdhIdentity();

        clientA = await connectSocket(baseUrl);

        // Non-string nickname object must not crash server
        const badNick = await emitAck(clientA, 'create_room', {
            nickname: { toString: null, valueOf: null },
            publicKey: idA.publicKeyBase64Url,
            roomSalt: info.roomSalt,
        });
        assert.equal(badNick.success, false);
        assert.equal(badNick.code, 'INVALID_NICKNAME');

        // Invalid ECDH key rejected
        const badKey = await emitAck(clientA, 'create_room', {
            nickname: 'Deniz',
            publicKey: 'not-a-valid-p256-key',
            roomSalt: info.roomSalt,
        });
        assert.equal(badKey.success, false);
        assert.equal(badKey.code, 'INVALID_PUBLIC_KEY');

        // Off-curve 65-byte 0x04 point rejected by native OpenSSL P-256 validation
        const offCurvePoint = Buffer.alloc(65, 0x01);
        offCurvePoint[0] = 0x04;
        const badCurve = await emitAck(clientA, 'create_room', {
            nickname: 'Deniz',
            publicKey: offCurvePoint.toString('base64url'),
            roomSalt: info.roomSalt,
        });
        assert.equal(badCurve.success, false);
        assert.equal(badCurve.code, 'INVALID_PUBLIC_KEY');

        // Host creates passwordless ECDH room
        const created = await emitAck(clientA, 'create_room', {
            nickname: 'Deniz',
            publicKey: idA.publicKeyBase64Url,
            roomSalt: info.roomSalt,
        });
        assert.equal(created.success, true);
        assert.equal(created.isCreator, true);
        assert.equal(created.nickname, 'Deniz');

        // Host generates passwordless single-use invite token
        const invRes = await emitAck(clientA, 'create_invite');
        assert.equal(invRes.success, true);
        assert.ok(invRes.token.length >= 32);

        // Peer B connects and joins using ONLY the invite token + nickname + ECDH public key
        clientB = await connectSocket(baseUrl);
        const hostNotifiedPromise = waitForEvent(clientA, 'user_joined');

        const joinB = await emitAck(clientB, 'join_with_invite', {
            token: invRes.token,
            nickname: 'Ege',
            publicKey: idB.publicKeyBase64Url,
            roomSalt: created.roomSalt,
        });
        assert.equal(joinB.success, true);
        assert.equal(joinB.participants.length, 2);
        assert.equal(joinB.peer.publicKey, idA.publicKeyBase64Url);

        const joinedEventOnA = await hostNotifiedPromise;
        assert.equal(joinedEventOnA.publicKey, idB.publicKeyBase64Url);

        // Both peers derive identical AES-256-GCM keys and SAS fingerprints independently
        const sessionA = await CryptoService.deriveSharedSession(idA, joinedEventOnA.publicKey, created.roomSalt);
        const sessionB = await CryptoService.deriveSharedSession(idB, joinB.peer.publicKey, joinB.roomSalt);
        assert.equal(sessionA.fingerprint, sessionB.fingerprint);

        // Guest cannot mint backup invites in a full 2/2 room
        const guestInvite = await emitAck(clientB, 'create_invite');
        assert.equal(guestInvite.success, false);
        assert.equal(guestInvite.code, 'HOST_ONLY_INVITE');

        // Host also cannot mint invites while room is full (2/2)
        const hostFullInvite = await emitAck(clientA, 'create_invite');
        assert.equal(hostFullInvite.success, false);
        assert.equal(hostFullInvite.code, 'ROOM_FULL');

        // Third user cannot reuse invite or join full room
        clientC = await connectSocket(baseUrl);
        const reused = await emitAck(clientC, 'join_with_invite', {
            token: invRes.token,
            nickname: 'Can',
            publicKey: idC.publicKeyBase64Url,
            roomSalt: created.roomSalt,
        });
        assert.equal(reused.success, false);
        assert.equal(reused.code, 'INVITE_USED');

        // Live bidirectional ECDH-encrypted messages
        const recvOnB = waitForEvent(clientB, 'receive_message');
        const encA = await CryptoService.encryptMessage('Telefondan selam ☢️', sessionA);
        const ackA = await emitAck(clientA, 'send_message', JSON.stringify(encA));
        assert.equal(ackA.success, true);
        const msgOnB = await recvOnB;
        assert.equal(await CryptoService.decryptMessage(msgOnB.payload, null, sessionB), 'Telefondan selam ☢️');

        const recvOnA = waitForEvent(clientA, 'receive_message');
        const encB = await CryptoService.encryptMessage('PC üzerinden alındı ✅', sessionB);
        const ackB = await emitAck(clientB, 'send_message', JSON.stringify(encB));
        assert.equal(ackB.success, true);
        const msgOnA = await recvOnA;
        assert.equal(await CryptoService.decryptMessage(msgOnA.payload, null, sessionA), 'PC üzerinden alındı ✅');

        // /deletelast + /deleteall + unauthorized respond_delete_all protection
        const lastDelPromise = waitForEvent(clientB, 'last_message_deleted');
        const delLast = await emitAck(clientA, 'delete_last_message');
        assert.equal(delLast.success, true);
        await lastDelPromise;

        const forged = await emitAck(clientB, 'respond_delete_all', { accepted: true });
        assert.equal(forged.success, false);

        const delReqOnB = waitForEvent(clientB, 'delete_all_request');
        await emitAck(clientA, 'request_delete_all');
        await delReqOnB;

        const clearedA = waitForEvent(clientA, 'all_messages_deleted');
        const clearedB = waitForEvent(clientB, 'all_messages_deleted');
        await emitAck(clientB, 'respond_delete_all', { accepted: true });
        await Promise.all([clearedA, clearedB]);
        assert.equal(appServer.store.count(), 0);

        // Room resets cleanly when both leave
        const saltBefore = appServer.getState().roomSalt;
        clientA.emit('quit_room');
        clientB.emit('quit_room');
        await new Promise((r) => setTimeout(r, 80));
        assert.equal(appServer.getState().hasRoom, false);
        assert.notEqual(appServer.getState().roomSalt, saltBefore);
    } finally {
        if (clientA) clientA.disconnect();
        if (clientB) clientB.disconnect();
        if (clientC) clientC.disconnect();
        await appServer.shutdown('test-cleanup');
    }
});

test('security: dynamic tunnel host whitelisting, host-only controls, CSWSH block, and tunnel teardown on shutdown', async () => {
    let tunnelStarted = false;
    let tunnelStopped = false;
    const mockTunnelManager = {
        async start() {
            tunnelStarted = true;
            return {
                url: 'https://demo-pistachio.trycloudflare.com',
                host: 'demo-pistachio.trycloudflare.com',
                provider: 'cloudflared',
            };
        },
        async stop() {
            if (tunnelStarted) tunnelStopped = true;
            tunnelStarted = false;
        },
        getStatus() {
            return { active: tunnelStarted, url: tunnelStarted ? 'https://demo-pistachio.trycloudflare.com' : null };
        },
    };

    const appServer = createAppServer({
        host: '127.0.0.1',
        port: 0,
        autoShutdown: false,
        quiet: true,
        tunnelManager: mockTunnelManager,
    });
    const { port, hostToken } = await appServer.start();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        // 1. Start tunnel via authenticated localhost host API
        const startRes = await fetch(`${baseUrl}/api/tunnel/start`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Host-Token': hostToken },
            body: JSON.stringify({ token: hostToken }),
        });
        assert.equal(startRes.status, 200);
        const startJson = await startRes.json();
        assert.equal(startJson.publicUrl, 'https://demo-pistachio.trycloudflare.com');

        // 2. Proxied remote visitor on the whitelisted tunnel Host gets 200 on room-info,
        //    but ZERO hostToken/canShutdown/canManageTunnel privileges
        const remoteSock = await connectSocket(baseUrl, {
            Host: 'demo-pistachio.trycloudflare.com',
            Origin: 'https://demo-pistachio.trycloudflare.com',
            'X-Forwarded-For': '198.51.100.42',
        });
        const idRemote = await CryptoService.createEcdhIdentity();
        // Remote visitor WITHOUT Host PIN or ?host= key CANNOT squat an empty room over a public tunnel
        const squatRes = await emitAck(remoteSock, 'create_room', {
            nickname: 'Bot',
            publicKey: idRemote.publicKeyBase64Url,
            roomSalt: appServer.getState().roomSalt,
        });
        assert.equal(squatRes.success, false);
        assert.equal(squatRes.code, 'HOST_AUTH_REQUIRED');
        remoteSock.disconnect();

        // 3. Unlisted Host header (DNS rebinding) and cross-origin WS rejected
        await assert.rejects(() => connectSocket(baseUrl, { Host: 'evil.example' }));
        await assert.rejects(() => connectSocket(baseUrl, { Origin: 'https://evil.example' }));

        // 4. Proxied /api/shutdown & /api/tunnel/stop rejected with 403
        const proxiedShutdown = await fetch(`${baseUrl}/api/shutdown`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'CF-Connecting-IP': '198.51.100.42',
                'X-Host-Token': hostToken,
            },
            body: JSON.stringify({ token: hostToken }),
        });
        assert.equal(proxiedShutdown.status, 403);

        // 5. Case-insensitive /API/room-info still enforces Cache-Control: no-store
        const upperApi = await fetch(`${baseUrl}/API/room-info`);
        assert.equal(upperApi.status, 200);
        assert.equal(upperApi.headers.get('cache-control'), 'no-store');

        // 6. Host leaving while public tunnel is active closes room and notifies remote guest
        const idHost = await CryptoService.createEcdhIdentity();
        const idGuest = await CryptoService.createEcdhIdentity();
        const hostSock = await connectSocket(baseUrl);
        const createdRoom = await emitAck(hostSock, 'create_room', {
            nickname: 'Host',
            publicKey: idHost.publicKeyBase64Url,
            roomSalt: appServer.getState().roomSalt,
        });
        assert.equal(createdRoom.success, true);

        const inv = await emitAck(hostSock, 'create_invite');
        assert.equal(inv.success, true);

        const guestSock = await connectSocket(baseUrl, {
            Host: 'demo-pistachio.trycloudflare.com',
            Origin: 'https://demo-pistachio.trycloudflare.com',
            'CF-Connecting-IP': '203.0.113.77',
        });
        const joinedGuest = await emitAck(guestSock, 'join_with_invite', {
            token: inv.token,
            nickname: 'Guest',
            publicKey: idGuest.publicKeyBase64Url,
            roomSalt: createdRoom.roomSalt,
        });
        assert.equal(joinedGuest.success, true);

        const closedPromise = waitForEvent(guestSock, 'room_closed_by_host');
        hostSock.emit('quit_room');
        await closedPromise;
        assert.equal(appServer.getState().hasRoom, false);

        hostSock.disconnect();
        guestSock.disconnect();
    } finally {
        await appServer.shutdown('tunnel-security-test');
    }

    // Tunnel MUST be unconditionally stopped on server shutdown
    assert.equal(tunnelStopped, true);
});

test('integration: headless Termux server hosted remotely from Phone B browser (Host PIN & ?host= key) inviting Phone C', async () => {
    let tunnelStopped = false;
    const mockTunnelManager = {
        async start() {
            return {
                url: 'https://termux-host.trycloudflare.com',
                host: 'termux-host.trycloudflare.com',
                provider: 'cloudflared',
            };
        },
        async stop() {
            tunnelStopped = true;
        },
        getStatus() {
            return { active: !tunnelStopped, url: 'https://termux-host.trycloudflare.com' };
        },
    };

    const appServer = createAppServer({
        host: '127.0.0.1',
        port: 0,
        autoShutdown: false,
        quiet: true,
        tunnelManager: mockTunnelManager,
    });
    const { port, hostPin, hostAccessKey } = await appServer.start();
    await appServer.startTunnel();
    const baseUrl = `http://127.0.0.1:${port}`;

    let phoneB;
    let phoneC;

    try {
        // 1. Remote browser room-info (with real tunnel Host header) indicates requiresHostAuth: true
        const infoRes = await rawHttpRequest(port, {
            method: 'GET',
            path: '/api/room-info',
            headers: {
                Host: 'termux-host.trycloudflare.com',
                'CF-Connecting-IP': '198.51.100.5',
            },
        });
        assert.equal(infoRes.status, 200);
        const info = infoRes.json;
        assert.equal(info.requiresHostAuth, true);
        assert.equal(info.hostToken, null);
        assert.equal(info.isHost, false);

        const idB = await CryptoService.createEcdhIdentity();
        const idC = await CryptoService.createEcdhIdentity();

        phoneB = await connectSocket(baseUrl, {
            Host: 'termux-host.trycloudflare.com',
            Origin: 'https://termux-host.trycloudflare.com',
            'CF-Connecting-IP': '198.51.100.5',
        });

        // 2. Wrong 6-digit PIN is rejected
        const wrongPin = await emitAck(phoneB, 'create_room', {
            nickname: 'Deniz',
            publicKey: idB.publicKeyBase64Url,
            roomSalt: info.roomSalt,
            hostPin: '000-000',
        });
        assert.equal(wrongPin.success, false);
        assert.equal(wrongPin.code, 'INVALID_HOST_AUTH');

        // 3. Valid Termux 6-digit Host PIN authenticates Phone B as room host
        const created = await emitAck(phoneB, 'create_room', {
            nickname: 'Deniz',
            publicKey: idB.publicKeyBase64Url,
            roomSalt: info.roomSalt,
            hostPin,
        });
        assert.equal(created.success, true);
        assert.equal(created.canShutdown, true);
        assert.ok(created.hostSessionToken);

        // 4. Phone B mints passwordless invite for Phone C
        const inv = await emitAck(phoneB, 'create_invite');
        assert.equal(inv.success, true);
        assert.equal(inv.publicUrl, 'https://termux-host.trycloudflare.com');

        phoneC = await connectSocket(baseUrl, {
            Host: 'termux-host.trycloudflare.com',
            Origin: 'https://termux-host.trycloudflare.com',
            'CF-Connecting-IP': '203.0.113.9',
        });
        const hostJoinedEvt = waitForEvent(phoneB, 'user_joined');
        const joinedC = await emitAck(phoneC, 'join_with_invite', {
            token: inv.token,
            nickname: 'Ege',
            publicKey: idC.publicKeyBase64Url,
            roomSalt: created.roomSalt,
        });
        assert.equal(joinedC.success, true);

        const evtB = await hostJoinedEvt;
        const sessB = await CryptoService.deriveSharedSession(idB, evtB.publicKey, created.roomSalt);
        const sessC = await CryptoService.deriveSharedSession(idC, joinedC.peer.publicKey, joinedC.roomSalt);
        assert.equal(sessB.fingerprint, sessC.fingerprint);

        // Bidirectional live ECDH messaging between Phone B and Phone C
        const recvC = waitForEvent(phoneC, 'receive_message');
        const enc = await CryptoService.encryptMessage('Termux sunucudan kurulumsuz sohbet!', sessB);
        assert.equal((await emitAck(phoneB, 'send_message', JSON.stringify(enc))).success, true);
        assert.equal(await CryptoService.decryptMessage((await recvC).payload, null, sessC), 'Termux sunucudan kurulumsuz sohbet!');

        // 5. Phone C cannot shut down the Termux server
        const badShut = await rawHttpRequest(port, {
            method: 'POST',
            path: '/api/shutdown',
            headers: {
                Host: 'termux-host.trycloudflare.com',
                Origin: 'https://termux-host.trycloudflare.com',
                'CF-Connecting-IP': '203.0.113.9',
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ token: 'forged-guest-token' }),
        });
        assert.equal(badShut.status, 403);

        // 6. Phone B leaves, then re-authenticates via one-tap ?host=<hostAccessKey>
        phoneB.emit('quit_room');
        await new Promise((r) => setTimeout(r, 60));

        const createdWithKey = await emitAck(phoneB, 'create_room', {
            nickname: 'Deniz',
            publicKey: idB.publicKeyBase64Url,
            roomSalt: appServer.getState().roomSalt,
            hostKey: hostAccessKey,
        });
        assert.equal(createdWithKey.success, true);

        // 7. Authenticated remote host Phone B CAN shut down the Termux server & tunnel cleanly
        const okShut = await rawHttpRequest(port, {
            method: 'POST',
            path: '/api/shutdown',
            headers: {
                Host: 'termux-host.trycloudflare.com',
                Origin: 'https://termux-host.trycloudflare.com',
                'CF-Connecting-IP': '198.51.100.5',
                'Content-Type': 'application/json',
                'X-Host-Token': createdWithKey.hostSessionToken,
            },
            body: JSON.stringify({ token: createdWithKey.hostSessionToken }),
        });
        assert.equal(okShut.status, 200);
        await new Promise((r) => setTimeout(r, 120));
        assert.equal(tunnelStopped, true);
        assert.equal(appServer.server.listening, false);
    } finally {
        if (phoneB) phoneB.disconnect();
        if (phoneC) phoneC.disconnect();
        await appServer.shutdown('remote-host-test-cleanup');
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

test('launcher: parses --port flags safely and falls back cleanly on EADDRINUSE', async () => {
    assert.equal(readPortArg(['--port', '4123'], undefined), 4123);
    assert.equal(readPortArg(['--port=4567'], undefined), 4567);
    assert.equal(readPortArg([], 'invalid'), 3000);

    const first = createAppServer({ host: '127.0.0.1', port: 0, autoShutdown: false, quiet: true });
    const { port: busyPort } = await first.start();
    let second = null;
    try {
        const started = await startWithPortFallback('127.0.0.1', busyPort, false, null, 5, { quiet: true });
        second = started.appInstance;
        assert.equal(started.port, busyPort + 1);
    } finally {
        if (second) await second.shutdown('launcher-test');
        await first.shutdown('launcher-test');
    }
});
