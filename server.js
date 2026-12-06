/**
 * server.js
 * Express + Socket.io Server for SecureChat Local
 *
 * Security & Lifecycle Architecture:
 * - Zero-knowledge room authentication: clients derive an authVerifier via PBKDF2+HKDF
 *   from (roomPassword, roomSalt); the server stores only SHA-256(authVerifier) and never
 *   receives plaintext room passwords, decryption keys, or SAS fingerprints.
 * - Zero-disk ephemeral storage: all encrypted messages live strictly in RAM and are wiped
 *   when the room empties or the server shuts down.
 * - Defense-in-depth local boundary: strict Origin/Host checks (blocks CSWSH and DNS
 *   rebinding), proxy-aware localhost shutdown checks, IP-scoped auth rate limiting.
 * - Cross-platform auto-shutdown: supports graceful exit on SIGINT/SIGTERM, explicit
 *   localhost-only shutdown, and automatic exit after the last browser tab closes.
 */

'use strict';

require('dotenv').config({ quiet: true });

const express = require('express');
const http = require('http');
const os = require('os');
const crypto = require('crypto');
const path = require('path');
const { Server } = require('socket.io');
const { createMessageStore } = require('./store.js');
const { startCleanupJob } = require('./cleanup.js');

const CHAT_ROOM = 'secure_chat_room';
const MAX_ROOM_USERS = 2;
const INVITE_TTL_MS = 5 * 60 * 1000;
const DELETE_ALL_REQUEST_TTL_MS = 2 * 60 * 1000;
const MAX_PAYLOAD_BYTES = 256 * 1024;
const MAX_CIPHERTEXT_CHARS = 180 * 1024;
const AUTH_VERIFIER_RE = /^[A-Za-z0-9_-]{32,128}$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const LOOPBACK_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$/i;

const RATE_LIMITS = {
    auth: { max: 10, windowMs: 60_000, scope: 'ip' },
    invite: { max: 10, windowMs: 60_000, scope: 'ip' },
    message: { max: 40, windowMs: 10_000, scope: 'socket' },
};

function hashVerifier(verifier) {
    return crypto.createHash('sha256').update(verifier, 'utf8').digest();
}

function constantTimeDigestEquals(a, b) {
    if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length) {
        return false;
    }
    return crypto.timingSafeEqual(a, b);
}

function generateRoomSalt() {
    return crypto.randomBytes(16).toString('base64url');
}

function sanitizeNickname(nickname) {
    if (typeof nickname !== 'string') return '';
    return nickname
        .replace(/[\u0000-\u001f\u007f]/g, '')
        .trim()
        .slice(0, 20);
}

function normalizeNickname(nickname) {
    return sanitizeNickname(nickname).toLowerCase();
}

function isLoopbackAddress(remoteAddress) {
    if (typeof remoteAddress !== 'string' || remoteAddress.length === 0) return false;
    return (
        remoteAddress === '127.0.0.1' ||
        remoteAddress === '::1' ||
        remoteAddress === '::ffff:127.0.0.1'
    );
}

function hasProxyHeaders(headers) {
    if (!headers || typeof headers !== 'object') return false;
    return Boolean(
        headers['x-forwarded-for'] ||
        headers.forwarded ||
        headers['x-real-ip'] ||
        headers['x-forwarded-host'] ||
        headers['x-forwarded-proto']
    );
}

function isTrustedLocalRequest(req, disableHttpShutdown = false) {
    if (disableHttpShutdown) return false;
    const remoteAddress = req.socket && req.socket.remoteAddress;
    if (!isLoopbackAddress(remoteAddress)) return false;
    if (hasProxyHeaders(req.headers)) return false;
    const hostHeader = req.headers && req.headers.host;
    if (typeof hostHeader !== 'string' || !LOOPBACK_HOST_RE.test(hostHeader)) {
        return false;
    }
    return true;
}

function isSameOriginHeader(origin, hostHeader) {
    if (!origin) return true;
    if (typeof origin !== 'string' || typeof hostHeader !== 'string') return false;
    try {
        const parsed = new URL(origin);
        return (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
            parsed.host.toLowerCase() === hostHeader.toLowerCase();
    } catch {
        return false;
    }
}

function getLanIPv4() {
    const nets = os.networkInterfaces();
    for (const entries of Object.values(nets)) {
        if (!Array.isArray(entries)) continue;
        for (const info of entries) {
            if (info && info.family === 'IPv4' && !info.internal) {
                return info.address;
            }
        }
    }
    return null;
}

function formatHttpHost(host) {
    if (host === '0.0.0.0' || host === '::') return '127.0.0.1';
    if (host.includes(':') && !host.startsWith('[')) return `[${host}]`;
    return host;
}

function parseNonNegativeInt(raw, fallback) {
    if (raw === undefined || raw === null || raw === '') return fallback;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed < 0) return fallback;
    return Math.floor(parsed);
}

function validateEncryptedPayload(rawPayload) {
    let parsed = rawPayload;
    if (typeof parsed === 'string') {
        if (Buffer.byteLength(parsed, 'utf8') > MAX_PAYLOAD_BYTES) {
            return { ok: false, error: 'Message payload exceeds maximum size limit.' };
        }
        try {
            parsed = JSON.parse(parsed);
        } catch {
            return { ok: false, error: 'Invalid payload format (malformed JSON).' };
        }
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { ok: false, error: 'Invalid payload format.' };
    }

    const { ciphertext, iv } = parsed;
    if (typeof ciphertext !== 'string' || ciphertext.length === 0 || ciphertext.length > MAX_CIPHERTEXT_CHARS) {
        return { ok: false, error: 'Invalid or oversized encrypted content.' };
    }
    if (!STRICT_BASE64_RE.test(ciphertext)) {
        return { ok: false, error: 'Invalid ciphertext encoding.' };
    }

    if (typeof iv !== 'string' || iv.length !== 16 || !STRICT_BASE64_RE.test(iv)) {
        return { ok: false, error: 'Invalid initialization vector (IV).' };
    }
    const ivBytes = Buffer.from(iv, 'base64');
    if (ivBytes.length !== 12) {
        return { ok: false, error: 'AES-GCM IV must be exactly 12 bytes.' };
    }

    const canonical = JSON.stringify({ v: 1, ciphertext, iv });
    if (Buffer.byteLength(canonical, 'utf8') > MAX_PAYLOAD_BYTES) {
        return { ok: false, error: 'Message payload exceeds maximum size limit.' };
    }

    return { ok: true, payloadStr: canonical };
}

function createRateLimiter() {
    const buckets = new Map();

    function consume(subjectKey, action) {
        const rule = RATE_LIMITS[action];
        if (!rule) return true;

        const key = `${action}:${subjectKey}`;
        const now = Date.now();
        const existing = buckets.get(key) || [];
        const recent = existing.filter((ts) => now - ts < rule.windowMs);

        if (recent.length >= rule.max) {
            buckets.set(key, recent);
            return false;
        }
        recent.push(now);
        buckets.set(key, recent);
        return true;
    }

    function clearSocket(socketId) {
        for (const [action, rule] of Object.entries(RATE_LIMITS)) {
            if (rule.scope === 'socket') {
                buckets.delete(`${action}:${socketId}`);
            }
        }
    }

    function sweepExpired() {
        const now = Date.now();
        for (const [key, timestamps] of buckets.entries()) {
            const action = key.slice(0, key.indexOf(':'));
            const rule = RATE_LIMITS[action];
            if (!rule) {
                buckets.delete(key);
                continue;
            }
            const recent = timestamps.filter((ts) => now - ts < rule.windowMs);
            if (recent.length === 0) {
                buckets.delete(key);
            } else {
                buckets.set(key, recent);
            }
        }
    }

    return { consume, clearSocket, sweepExpired };
}

function createAppServer(options = {}) {
    const host = options.host || process.env.HOST || '127.0.0.1';
    const port = parseNonNegativeInt(options.port !== undefined ? options.port : process.env.PORT, 3000);
    const autoShutdown = Boolean(options.autoShutdown ?? (process.env.AUTO_SHUTDOWN === '1'));
    const shutdownGraceMs = parseNonNegativeInt(
        options.shutdownGraceMs !== undefined ? options.shutdownGraceMs : process.env.SHUTDOWN_GRACE_MS,
        8000
    );
    const disableHttpShutdown = Boolean(
        options.disableHttpShutdown ?? (process.env.DISABLE_HTTP_SHUTDOWN === '1')
    );
    const onShutdown = typeof options.onShutdown === 'function' ? options.onShutdown : null;
    const quiet = Boolean(options.quiet);
    const boundToLoopback = isLoopbackAddress(host) || host === 'localhost';

    const log = (...args) => {
        if (!quiet) console.log(...args);
    };

    const store = options.store || createMessageStore();
    const rateLimiter = createRateLimiter();

    const app = express();
    app.disable('x-powered-by');
    app.use(express.json({ limit: '16kb' }));

    // Security headers & DNS rebinding / cross-origin API protection
    app.use((req, res, next) => {
        res.setHeader(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        );
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

        if (req.path.startsWith('/api/')) {
            res.setHeader('Cache-Control', 'no-store');
            const hostHeader = req.headers.host;
            if (boundToLoopback && (!hostHeader || !LOOPBACK_HOST_RE.test(hostHeader))) {
                res.status(403).json({ ok: false, error: 'Forbidden host header.' });
                return;
            }
            if (req.headers.origin && !isSameOriginHeader(req.headers.origin, hostHeader)) {
                res.status(403).json({ ok: false, error: 'Cross-origin API request rejected.' });
                return;
            }
        }
        next();
    });

    const server = http.createServer(app);
    const io = new Server(server, {
        maxHttpBufferSize: 1 * 1024 * 1024,
        serveClient: true,
        allowRequest: (req, callback) => {
            const hostHeader = req.headers && req.headers.host;
            if (boundToLoopback && (!hostHeader || !LOOPBACK_HOST_RE.test(hostHeader))) {
                callback('Forbidden host header', false);
                return;
            }
            const origin = req.headers && req.headers.origin;
            if (origin && !isSameOriginHeader(origin, hostHeader)) {
                callback('Cross-origin WebSocket connection rejected', false);
                return;
            }
            callback(null, true);
        },
    });

    // Room ephemeral security state
    let roomSalt = generateRoomSalt();
    let roomAuthDigest = null;
    let pendingDeleteAll = null; // { requesterId, requesterNick, createdAt }
    const inviteTokens = new Map();

    // Host shutdown token (direct localhost-only, never exposed behind proxies)
    const shutdownToken = crypto.randomBytes(24).toString('base64url');
    const shutdownTokenDigest = hashVerifier(shutdownToken);

    // Auto-shutdown connection lifecycle tracking
    let activeSocketCount = 0;
    let hadAnyClient = false;
    let autoShutdownTimer = null;
    let isShuttingDown = false;
    let shutdownPromise = null;

    function getRoomSockets() {
        const room = io.sockets.adapter.rooms.get(CHAT_ROOM);
        if (!room || room.size === 0) return [];
        const list = [];
        for (const socketId of room) {
            const clientSocket = io.sockets.sockets.get(socketId);
            if (clientSocket) list.push(clientSocket);
        }
        return list;
    }

    function getRoomParticipants() {
        return getRoomSockets().map((s) => ({
            id: s.id,
            nickname: (s.data && s.data.nickname) || 'Anonymous',
        }));
    }

    function isNicknameTakenInRoom(nickname) {
        const normalizedTarget = normalizeNickname(nickname);
        return getRoomSockets().some(
            (s) => normalizeNickname((s.data && s.data.nickname) || 'Anonymous') === normalizedTarget
        );
    }

    function cleanupExpiredInvites() {
        const now = Date.now();
        for (const [token, invite] of inviteTokens.entries()) {
            if (!invite || invite.expiresAt <= now) {
                inviteTokens.delete(token);
            }
        }
    }

    function expireStaleDeleteAll() {
        if (pendingDeleteAll && Date.now() - pendingDeleteAll.createdAt > DELETE_ALL_REQUEST_TTL_MS) {
            pendingDeleteAll = null;
            io.to(CHAT_ROOM).emit('delete_all_cancelled');
        }
    }

    function generateInviteToken() {
        let token = crypto.randomBytes(32).toString('base64url');
        while (inviteTokens.has(token)) {
            token = crypto.randomBytes(32).toString('base64url');
        }
        return token;
    }

    function broadcastRoomStatus() {
        io.emit('room_info_changed', {
            hasRoom: roomAuthDigest !== null,
            userCount: getRoomSockets().length,
            maxUsers: MAX_ROOM_USERS,
            roomSalt,
        });
    }

    function resetRoomState(reason) {
        store.deleteAllMessages();
        roomAuthDigest = null;
        roomSalt = generateRoomSalt();
        inviteTokens.clear();
        pendingDeleteAll = null;
        if (reason) {
            log(`[room] Reset complete (${reason}). Ephemeral data wiped.`);
        }
        if (!isShuttingDown) {
            broadcastRoomStatus();
        }
    }

    function cancelAutoShutdownTimer() {
        if (autoShutdownTimer) {
            clearTimeout(autoShutdownTimer);
            autoShutdownTimer = null;
        }
    }

    function scheduleAutoShutdownIfIdle() {
        if (!autoShutdown || !hadAnyClient || activeSocketCount > 0 || isShuttingDown) {
            return;
        }
        cancelAutoShutdownTimer();
        autoShutdownTimer = setTimeout(() => {
            autoShutdownTimer = null;
            if (activeSocketCount === 0 && !isShuttingDown) {
                log('[lifecycle] All windows closed. Shutting down cleanly...');
                shutdown('all-clients-closed');
            }
        }, shutdownGraceMs);
        if (typeof autoShutdownTimer.unref === 'function') {
            autoShutdownTimer.unref();
        }
    }

    const maintenanceTimer = setInterval(() => {
        cleanupExpiredInvites();
        expireStaleDeleteAll();
        rateLimiter.sweepExpired();
    }, 60_000);
    if (typeof maintenanceTimer.unref === 'function') {
        maintenanceTimer.unref();
    }

    const cleanupJob = startCleanupJob(store, undefined, { quiet });

    // REST API Endpoints
    app.get('/api/health', (_req, res) => {
        res.json({
            ok: true,
            clients: activeSocketCount,
            roomUsers: getRoomSockets().length,
        });
    });

    app.get('/api/room-info', (req, res) => {
        const participants = getRoomParticipants();
        const isLocal = isTrustedLocalRequest(req, disableHttpShutdown);

        res.json({
            hasRoom: roomAuthDigest !== null,
            userCount: participants.length,
            maxUsers: MAX_ROOM_USERS,
            roomSalt,
            canShutdown: isLocal,
            shutdownToken: isLocal ? shutdownToken : null,
        });
    });

    app.post('/api/shutdown', (req, res) => {
        if (!isTrustedLocalRequest(req, disableHttpShutdown)) {
            res.status(403).json({ ok: false, error: 'Shutdown is only permitted directly from localhost.' });
            return;
        }

        const fetchSite = req.get('sec-fetch-site');
        if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
            res.status(403).json({ ok: false, error: 'Cross-site shutdown request rejected.' });
            return;
        }

        let providedToken = req.get('x-shutdown-token') || '';
        if (!providedToken && req.body && typeof req.body === 'object' && typeof req.body.token === 'string') {
            providedToken = req.body.token;
        }

        if (
            typeof providedToken !== 'string' ||
            providedToken.length === 0 ||
            !constantTimeDigestEquals(hashVerifier(providedToken), shutdownTokenDigest)
        ) {
            res.status(403).json({ ok: false, error: 'Invalid shutdown token.' });
            return;
        }

        res.json({ ok: true, message: 'Server shutting down cleanly.' });
        setImmediate(() => {
            shutdown('api-shutdown');
        });
    });

    // Serve static frontend assets
    app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'ignore' }));

    function handleLeaveRoom(socket, voluntary) {
        if (!socket.data || !socket.data.joined) return;
        const nick = socket.data.nickname || 'Anonymous';
        socket.data.joined = false;
        if (voluntary && socket.rooms.has(CHAT_ROOM)) {
            socket.leave(CHAT_ROOM);
        }

        if (pendingDeleteAll) {
            pendingDeleteAll = null;
            socket.to(CHAT_ROOM).emit('delete_all_cancelled');
        }

        const remainingParticipants = getRoomParticipants();
        socket.to(CHAT_ROOM).emit('user_left', {
            id: socket.id,
            nickname: nick,
            participants: remainingParticipants,
        });

        log(`[room] ${nick} (${socket.id}) ${voluntary ? 'left' : 'disconnected'}. Remaining: ${remainingParticipants.length}`);

        if (remainingParticipants.length === 0) {
            resetRoomState(voluntary ? 'room-empty-after-quit' : 'room-empty-after-disconnect');
        } else {
            broadcastRoomStatus();
        }
    }

    function getClientRateKey(socket, action) {
        const rule = RATE_LIMITS[action];
        if (rule && rule.scope === 'ip') {
            return (socket.handshake && socket.handshake.address) || socket.id;
        }
        return socket.id;
    }

    io.on('connection', (socket) => {
        activeSocketCount++;
        hadAnyClient = true;
        cancelAutoShutdownTimer();
        log(`[socket] Connected: ${socket.id} (active: ${activeSocketCount})`);

        socket.on('join_room', (data, callback) => {
            if (typeof callback !== 'function') return;
            if (!rateLimiter.consume(getClientRateKey(socket, 'auth'), 'auth')) {
                callback({ success: false, error: 'Too many join attempts. Please wait a minute.', code: 'RATE_LIMITED' });
                return;
            }

            if (socket.data.joined) {
                callback({ success: false, error: 'Already in the room.', code: 'ALREADY_JOINED' });
                return;
            }

            if (!data || typeof data !== 'object') {
                callback({ success: false, error: 'Invalid join request.', code: 'INVALID_REQUEST' });
                return;
            }

            const { authVerifier, nickname, roomSalt: clientSalt } = data;
            if (clientSalt !== undefined && clientSalt !== roomSalt) {
                callback({
                    success: false,
                    error: 'Room session refreshed. Retrying with current salt.',
                    code: 'STALE_SALT',
                    roomSalt,
                });
                return;
            }

            const userNick = sanitizeNickname(nickname);
            if (!userNick) {
                callback({ success: false, error: 'Please enter a valid nickname.', code: 'INVALID_NICKNAME' });
                return;
            }

            if (typeof authVerifier !== 'string' || !AUTH_VERIFIER_RE.test(authVerifier)) {
                callback({ success: false, error: 'Invalid authentication credentials.', code: 'INVALID_AUTH' });
                return;
            }

            if (getRoomSockets().length >= MAX_ROOM_USERS) {
                callback({ success: false, error: 'Room is full (maximum 2 users).', code: 'ROOM_FULL' });
                return;
            }

            // Authenticate BEFORE nickname collision check (prevents unauthenticated nickname enumeration)
            const incomingDigest = hashVerifier(authVerifier);
            let isCreator = false;
            if (roomAuthDigest === null) {
                roomAuthDigest = incomingDigest;
                isCreator = true;
                log(`[room] New room initialized by ${userNick} (${socket.id}).`);
            } else {
                if (!constantTimeDigestEquals(incomingDigest, roomAuthDigest)) {
                    log(`[room] Rejected invalid password from ${socket.id}.`);
                    callback({ success: false, error: 'Incorrect room password.', code: 'INVALID_PASSWORD' });
                    return;
                }
                if (isNicknameTakenInRoom(userNick)) {
                    callback({ success: false, error: 'This nickname is already in use in this room.', code: 'NICKNAME_TAKEN' });
                    return;
                }
            }

            socket.data.nickname = userNick;
            socket.data.joined = true;
            socket.join(CHAT_ROOM);

            const participants = getRoomParticipants();
            socket.to(CHAT_ROOM).emit('user_joined', {
                id: socket.id,
                nickname: userNick,
                participants,
            });
            broadcastRoomStatus();

            callback({
                success: true,
                isCreator,
                socketId: socket.id,
                nickname: userNick,
                roomSalt,
                participants,
                messages: store.getAllMessages(),
            });
        });

        socket.on('create_invite', (callback) => {
            if (typeof callback !== 'function') return;
            if (!socket.rooms.has(CHAT_ROOM)) {
                callback({ success: false, error: 'Join the room first.', code: 'NOT_IN_ROOM' });
                return;
            }
            if (!rateLimiter.consume(getClientRateKey(socket, 'invite'), 'invite')) {
                callback({ success: false, error: 'Too many invite requests. Wait a moment.', code: 'RATE_LIMITED' });
                return;
            }
            if (roomAuthDigest === null) {
                callback({ success: false, error: 'Room is not initialized.', code: 'ROOM_NOT_READY' });
                return;
            }

            cleanupExpiredInvites();
            const token = generateInviteToken();
            inviteTokens.set(token, {
                expiresAt: Date.now() + INVITE_TTL_MS,
                used: false,
                createdBy: socket.id,
            });

            callback({
                success: true,
                token,
                expiresInMs: INVITE_TTL_MS,
            });
        });

        socket.on('join_room_with_invite', (data, callback) => {
            if (typeof callback !== 'function') return;
            if (!rateLimiter.consume(getClientRateKey(socket, 'auth'), 'auth')) {
                callback({ success: false, error: 'Too many join attempts. Please wait a minute.', code: 'RATE_LIMITED' });
                return;
            }

            if (socket.data.joined) {
                callback({ success: false, error: 'Already in the room.', code: 'ALREADY_JOINED' });
                return;
            }

            if (!data || typeof data !== 'object') {
                callback({ success: false, error: 'Invalid invite request.', code: 'INVALID_INVITE' });
                return;
            }

            const { token, nickname, authVerifier, roomSalt: clientSalt } = data;
            cleanupExpiredInvites();

            if (clientSalt !== undefined && clientSalt !== roomSalt) {
                callback({
                    success: false,
                    error: 'Room session refreshed. Retrying with current salt.',
                    code: 'STALE_SALT',
                    roomSalt,
                });
                return;
            }

            if (typeof token !== 'string' || token.length < 16) {
                callback({ success: false, error: 'Invalid invite link.', code: 'INVALID_INVITE' });
                return;
            }

            const invite = inviteTokens.get(token);
            if (!invite) {
                callback({ success: false, error: 'Invite link not found or expired.', code: 'INVITE_INVALID_OR_EXPIRED' });
                return;
            }

            if (invite.used) {
                callback({ success: false, error: 'This invite link has already been used.', code: 'INVITE_USED' });
                return;
            }

            if (invite.expiresAt <= Date.now()) {
                inviteTokens.delete(token);
                callback({ success: false, error: 'Invite link expired. Ask for a new one.', code: 'INVITE_EXPIRED' });
                return;
            }

            const userNick = sanitizeNickname(nickname);
            if (!userNick) {
                callback({ success: false, error: 'Please enter a valid nickname.', code: 'INVALID_NICKNAME' });
                return;
            }

            if (typeof authVerifier !== 'string' || !AUTH_VERIFIER_RE.test(authVerifier)) {
                callback({ success: false, error: 'Missing or invalid encryption credentials from invite link.', code: 'INVALID_AUTH' });
                return;
            }

            if (getRoomSockets().length >= MAX_ROOM_USERS) {
                callback({ success: false, error: 'Room is full (maximum 2 users).', code: 'ROOM_FULL' });
                return;
            }

            if (roomAuthDigest === null) {
                inviteTokens.delete(token);
                callback({ success: false, error: 'The room is no longer active.', code: 'INVITE_INVALID' });
                return;
            }

            const incomingDigest = hashVerifier(authVerifier);
            if (!constantTimeDigestEquals(incomingDigest, roomAuthDigest)) {
                callback({ success: false, error: 'Invite credentials do not match the active room.', code: 'INVALID_PASSWORD' });
                return;
            }

            if (isNicknameTakenInRoom(userNick)) {
                callback({ success: false, error: 'This nickname is already in use in this room.', code: 'NICKNAME_TAKEN' });
                return;
            }

            invite.used = true;
            socket.data.nickname = userNick;
            socket.data.joined = true;
            socket.join(CHAT_ROOM);

            const participants = getRoomParticipants();
            socket.to(CHAT_ROOM).emit('user_joined', {
                id: socket.id,
                nickname: userNick,
                participants,
            });
            broadcastRoomStatus();

            log(`[room] ${userNick} (${socket.id}) joined via invite (${participants.length}/${MAX_ROOM_USERS}).`);

            callback({
                success: true,
                isCreator: false,
                socketId: socket.id,
                nickname: userNick,
                roomSalt,
                participants,
                messages: store.getAllMessages(),
            });
        });

        socket.on('send_message', (rawPayload, callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'You have not joined a room.' });
                return;
            }

            if (!rateLimiter.consume(getClientRateKey(socket, 'message'), 'message')) {
                if (typeof callback === 'function') callback({ success: false, error: 'Slow down — too many messages sent.' });
                return;
            }

            const validated = validateEncryptedPayload(rawPayload);
            if (!validated.ok) {
                if (typeof callback === 'function') callback({ success: false, error: validated.error });
                return;
            }

            try {
                const { record } = store.insertMessage(socket.id, socket.data.nickname, validated.payloadStr);
                socket.to(CHAT_ROOM).emit('receive_message', record);
                if (typeof callback === 'function') {
                    callback({ success: true, id: record.id, timestamp: record.timestamp });
                }
            } catch (err) {
                console.error('[room] Error saving/sending message:', err);
                if (typeof callback === 'function') callback({ success: false, error: 'Failed to send message.' });
            }
        });

        socket.on('typing', (data) => {
            if (!socket.rooms.has(CHAT_ROOM)) return;
            const isTyping = Boolean(data && data.isTyping);
            socket.to(CHAT_ROOM).emit('peer_typing', {
                nickname: socket.data.nickname || 'Anonymous',
                isTyping,
            });
        });

        socket.on('delete_my_messages', (callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'You have not joined a room.' });
                return;
            }
            const normalizedNick = normalizeNickname(socket.data.nickname);
            const result = store.deleteMessagesBySender(socket.id, normalizedNick);
            socket.to(CHAT_ROOM).emit('messages_deleted', {
                nickname: socket.data.nickname,
                senderId: socket.id,
                deleted: result.changes,
            });
            if (typeof callback === 'function') callback({ success: true, deleted: result.changes });
        });

        socket.on('delete_last_message', (callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'You have not joined a room.' });
                return;
            }
            const normalizedNick = normalizeNickname(socket.data.nickname);
            const result = store.deleteLastMessageBySender(socket.id, normalizedNick);
            if (result.changes > 0) {
                socket.to(CHAT_ROOM).emit('last_message_deleted', {
                    nickname: socket.data.nickname,
                    senderId: socket.id,
                    deletedId: result.deletedId,
                });
                if (typeof callback === 'function') callback({ success: true, deletedId: result.deletedId });
            } else if (typeof callback === 'function') {
                callback({ success: false, error: 'No messages to delete.' });
            }
        });

        socket.on('request_delete_all', (callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'You have not joined a room.' });
                return;
            }

            expireStaleDeleteAll();
            const participants = getRoomSockets();
            if (participants.length <= 1) {
                store.deleteAllMessages();
                pendingDeleteAll = null;
                io.to(CHAT_ROOM).emit('all_messages_deleted');
                if (typeof callback === 'function') callback({ success: true, immediate: true });
                return;
            }

            if (pendingDeleteAll) {
                if (typeof callback === 'function') {
                    callback({ success: false, error: 'A delete-all request is already pending.', code: 'ALREADY_PENDING' });
                }
                return;
            }

            pendingDeleteAll = {
                requesterId: socket.id,
                requesterNick: socket.data.nickname || 'Anonymous',
                createdAt: Date.now(),
            };
            socket.to(CHAT_ROOM).emit('delete_all_request', {
                nickname: pendingDeleteAll.requesterNick,
                requesterId: socket.id,
            });
            if (typeof callback === 'function') callback({ success: true, immediate: false });
        });

        socket.on('respond_delete_all', (data, callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'You have not joined a room.' });
                return;
            }

            expireStaleDeleteAll();
            if (!pendingDeleteAll || pendingDeleteAll.requesterId === socket.id) {
                if (typeof callback === 'function') callback({ success: false, error: 'No pending delete-all request to respond to.' });
                return;
            }

            const { requesterId } = pendingDeleteAll;
            pendingDeleteAll = null;

            if (data && data.accepted === true) {
                store.deleteAllMessages();
                io.to(CHAT_ROOM).emit('all_messages_deleted');
                if (typeof callback === 'function') callback({ success: true, accepted: true });
            } else {
                const requesterSocket = io.sockets.sockets.get(requesterId);
                if (requesterSocket) {
                    requesterSocket.emit('delete_all_rejected', {
                        nickname: socket.data.nickname || 'Anonymous',
                    });
                }
                if (typeof callback === 'function') callback({ success: true, accepted: false });
            }
        });

        socket.on('quit_room', () => {
            handleLeaveRoom(socket, true);
        });

        socket.on('disconnect', () => {
            activeSocketCount = Math.max(0, activeSocketCount - 1);
            rateLimiter.clearSocket(socket.id);
            handleLeaveRoom(socket, false);
            log(`[socket] Disconnected: ${socket.id} (active: ${activeSocketCount})`);
            scheduleAutoShutdownIfIdle();
        });
    });

    function start() {
        return new Promise((resolve, reject) => {
            const onError = (err) => {
                server.off('listening', onListening);
                reject(err);
            };
            const onListening = () => {
                server.off('error', onError);
                const address = server.address();
                const boundPort = typeof address === 'object' && address ? address.port : port;
                resolve({ host, port: boundPort, shutdownToken });
            };
            server.once('error', onError);
            server.once('listening', onListening);
            server.listen(port, host);
        });
    }

    function shutdown(reason = 'manual') {
        if (shutdownPromise) return shutdownPromise;
        isShuttingDown = true;

        shutdownPromise = new Promise((resolve) => {
            let finalized = false;
            const finalize = (forced) => {
                if (finalized) return;
                finalized = true;
                clearTimeout(forceTimer);
                resolve({ reason, forced });
                if (onShutdown) onShutdown(reason);
            };

            cancelAutoShutdownTimer();
            clearInterval(maintenanceTimer);
            cleanupJob.stop();
            resetRoomState(`shutdown:${reason}`);

            io.emit('server_shutting_down', { reason });

            const forceTimer = setTimeout(() => {
                if (typeof server.closeAllConnections === 'function') {
                    server.closeAllConnections();
                }
                finalize(true);
            }, 2000);
            if (typeof forceTimer.unref === 'function') {
                forceTimer.unref();
            }

            // Brief delay allows server_shutting_down event to flush before socket teardown
            const flushTimer = setTimeout(() => {
                io.disconnectSockets(true);
                if (typeof server.closeIdleConnections === 'function') {
                    server.closeIdleConnections();
                }

                io.close(() => {
                    if (server.listening) {
                        if (typeof server.closeAllConnections === 'function') {
                            server.closeAllConnections();
                        }
                        server.close(() => finalize(false));
                    } else {
                        finalize(false);
                    }
                });
            }, 30);
            if (typeof flushTimer.unref === 'function') {
                flushTimer.unref();
            }
        });

        return shutdownPromise;
    }

    return {
        app,
        server,
        io,
        store,
        start,
        shutdown,
        getState() {
            return {
                hasRoom: roomAuthDigest !== null,
                roomSalt,
                activeSocketCount,
                roomUsers: getRoomSockets().length,
                pendingDeleteAll: Boolean(pendingDeleteAll),
                shutdownToken,
            };
        },
    };
}

if (require.main === module) {
    const args = new Set(process.argv.slice(2));
    const lanMode = args.has('--lan') || process.env.HOST === '0.0.0.0';
    const host = lanMode ? '0.0.0.0' : (process.env.HOST || '127.0.0.1');
    const autoShutdown = args.has('--auto-shutdown')
        ? true
        : args.has('--no-auto-shutdown')
            ? false
            : process.env.AUTO_SHUTDOWN === '1';

    const instance = createAppServer({
        host,
        port: parseNonNegativeInt(process.env.PORT, 3000),
        autoShutdown,
        onShutdown: () => {
            process.exit(0);
        },
    });

    instance.start().then(({ port }) => {
        console.log(`SecureChat Local running at http://${formatHttpHost(host)}:${port}`);
        if (host === '0.0.0.0') {
            const lanIp = getLanIPv4();
            if (lanIp) {
                console.log(`LAN address: http://${lanIp}:${port} (HTTPS proxy recommended for Web Crypto on LAN)`);
            }
        }
        if (autoShutdown) {
            console.log('Auto-shutdown enabled: server will exit cleanly after the last window closes.');
        }
    }).catch((err) => {
        console.error('Failed to start SecureChat Local:', err.message);
        process.exit(1);
    });

    const handleSignal = (sig) => {
        console.log(`\nReceived ${sig}, shutting down cleanly...`);
        instance.shutdown(sig);
    };
    process.on('SIGINT', () => handleSignal('SIGINT'));
    process.on('SIGTERM', () => handleSignal('SIGTERM'));
    process.on('SIGHUP', () => handleSignal('SIGHUP'));
}

module.exports = {
    createAppServer,
    validateEncryptedPayload,
    sanitizeNickname,
    isLoopbackAddress,
    isTrustedLocalRequest,
    getLanIPv4,
    formatHttpHost,
};
