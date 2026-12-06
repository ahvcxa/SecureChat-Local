/**
 * server.js
 * Express + Socket.io Server for SecureChat Local (v2.1)
 *
 * Security & Lifecycle Architecture:
 * - Passwordless One-Click Invites + True ECDH (P-256): invite links carry ONLY a
 *   single-use 256-bit opaque token (`?invite=<token>`) with zero password or key material
 *   in the URL. Peers generate ephemeral non-extractable ECDH P-256 keypairs in browser
 *   memory, exchange validated 65-byte public keys through the server, and derive shared
 *   AES-256-GCM keys + MITM-detecting SAS fingerprints with Perfect Forward Secrecy.
 * - Remote HTTPS Tunnel + USB Server-Phone Bridge: dynamically whitelists the active
 *   tunnel's exact public hostname (`allowedPublicHost`) while keeping privileged host
 *   controls (`/api/shutdown`, `/api/tunnel/*`, room creation) strictly direct-localhost.
 * - Zero-Disk & Zero-Daemon Lifecycle: encrypted messages exist only in RAM; closing the
 *   last window or stopping the server unconditionally kills any active HTTPS tunnel.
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
const { createTunnelManager } = require('./tunnel.js');

const CHAT_ROOM = 'secure_chat_room';
const MAX_ROOM_USERS = 2;
const INVITE_TTL_MS = 5 * 60 * 1000;
const DELETE_ALL_REQUEST_TTL_MS = 2 * 60 * 1000;
const MAX_PAYLOAD_BYTES = 256 * 1024;
const MAX_CIPHERTEXT_CHARS = 180 * 1024;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]{80,100}$/;
const LOOPBACK_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$/i;

const RATE_LIMITS = {
    auth: { max: 12, windowMs: 60_000, scope: 'ip' },
    hostAuth: { max: 5, windowMs: 5 * 60_000, scope: 'ip' },
    invite: { max: 12, windowMs: 60_000, scope: 'ip' },
    message: { max: 40, windowMs: 10_000, scope: 'socket' },
};
const MAX_GLOBAL_PIN_FAILURES = 10;

function generateHostPin() {
    return String(crypto.randomInt(100000, 1000000));
}

function formatHostPin(pin) {
    return `${pin.slice(0, 3)}-${pin.slice(3, 6)}`;
}

function normalizeHostPin(raw) {
    if (typeof raw !== 'string') return '';
    return raw.replace(/[\s-]+/g, '').trim();
}

function hashToken(value) {
    return crypto.createHash('sha256').update(value, 'utf8').digest();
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

// Standard ASN.1 SPKI header for uncompressed NIST P-256 public key (65 raw bytes)
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');

function validateEcdhPublicKey(rawKey) {
    if (typeof rawKey !== 'string' || !BASE64URL_RE.test(rawKey)) {
        return false;
    }
    try {
        const bytes = Buffer.from(rawKey, 'base64url');
        if (bytes.length !== 65 || bytes[0] !== 0x04) {
            return false;
        }
        // Native OpenSSL verification guarantees point lies on NIST P-256 curve
        crypto.createPublicKey({
            key: Buffer.concat([P256_SPKI_PREFIX, bytes]),
            format: 'der',
            type: 'spki',
        });
        return true;
    } catch {
        return false;
    }
}

function parsePublicUrlOption(rawUrl) {
    if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
        return { url: null, host: null };
    }
    try {
        const parsed = new URL(rawUrl.trim());
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
            return { url: null, host: null };
        }
        return {
            url: `${parsed.protocol}//${parsed.host}`,
            host: parsed.host.toLowerCase(),
        };
    } catch {
        return { url: null, host: null };
    }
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
        headers['x-forwarded-proto'] ||
        headers['cf-connecting-ip'] ||
        headers['cf-ray']
    );
}

function isTrustedLocalHeaders(remoteAddress, headers) {
    if (!isLoopbackAddress(remoteAddress)) return false;
    if (hasProxyHeaders(headers)) return false;
    const hostHeader = headers && headers.host;
    if (typeof hostHeader !== 'string' || !LOOPBACK_HOST_RE.test(hostHeader)) {
        return false;
    }
    return true;
}

function isTrustedLocalRequest(req, disableHostControls = false) {
    if (disableHostControls) return false;
    const remoteAddress = req.socket && req.socket.remoteAddress;
    return isTrustedLocalHeaders(remoteAddress, req.headers);
}

function normalizeHostComparison(hostHeader) {
    if (typeof hostHeader !== 'string') return '';
    return hostHeader.trim().toLowerCase().replace(/:443$/, '');
}

function isSameOriginHeader(origin, hostHeader) {
    if (!origin) return true;
    if (typeof origin !== 'string' || typeof hostHeader !== 'string') return false;
    try {
        const parsed = new URL(origin);
        return (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
            normalizeHostComparison(parsed.host) === normalizeHostComparison(hostHeader);
    } catch {
        return false;
    }
}

function getLocalInterfaceHosts() {
    const allowed = new Set(['127.0.0.1', 'localhost', '[::1]']);
    const nets = os.networkInterfaces();
    for (const entries of Object.values(nets)) {
        if (!Array.isArray(entries)) continue;
        for (const info of entries) {
            if (!info || !info.address) continue;
            if (info.family === 'IPv4') {
                allowed.add(info.address.toLowerCase());
            } else if (info.family === 'IPv6' && !info.address.startsWith('fe80:')) {
                allowed.add(`[${info.address.toLowerCase()}]`);
            }
        }
    }
    return allowed;
}

function extractHostWithoutPort(hostHeader) {
    const lowered = String(hostHeader || '').trim().toLowerCase();
    if (lowered.startsWith('[')) {
        const end = lowered.indexOf(']');
        return end !== -1 ? lowered.slice(0, end + 1) : lowered;
    }
    const colon = lowered.lastIndexOf(':');
    return colon !== -1 ? lowered.slice(0, colon) : lowered;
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

    const canonical = JSON.stringify({ v: 2, ciphertext, iv });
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

    // Public HTTPS URL & dynamically whitelisted tunnel host
    const staticPublic = parsePublicUrlOption(options.publicUrl ?? process.env.PUBLIC_URL);
    let activePublicUrl = staticPublic.url;
    let allowedPublicHost = staticPublic.host;
    let activeTunnelProvider = staticPublic.url ? 'custom' : null;
    let boundPort = port;

    const tunnelManager = options.tunnelManager || createTunnelManager({
        quiet,
        onUnexpectedClose: (provider) => {
            log(`[tunnel] Tunnel (${provider}) closed unexpectedly.`);
            activePublicUrl = staticPublic.url;
            allowedPublicHost = staticPublic.host;
            activeTunnelProvider = staticPublic.url ? 'custom' : null;
            broadcastRoomStatus();
        },
    });

    function isAllowedHostHeader(hostHeader) {
        if (typeof hostHeader !== 'string' || hostHeader.trim().length === 0) return false;
        if (/[\s/\\@]/.test(hostHeader)) return false;
        if (LOOPBACK_HOST_RE.test(hostHeader)) return true;
        if (allowedPublicHost && normalizeHostComparison(hostHeader) === normalizeHostComparison(allowedPublicHost)) {
            return true;
        }
        if (!boundToLoopback) {
            const bareHost = extractHostWithoutPort(hostHeader);
            return getLocalInterfaceHosts().has(bareHost);
        }
        return false;
    }

    const app = express();
    app.disable('x-powered-by');
    app.use(express.json({ limit: '16kb' }));

    // Security headers + DNS rebinding / cross-origin protection
    app.use((req, res, next) => {
        res.setHeader(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        );
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'no-referrer');
        res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

        const hostHeader = req.headers.host;
        if (!isAllowedHostHeader(hostHeader)) {
            res.status(403).json({ ok: false, error: 'Forbidden host header.' });
            return;
        }

        if (req.path.toLowerCase().startsWith('/api/')) {
            res.setHeader('Cache-Control', 'no-store');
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
            if (!isAllowedHostHeader(hostHeader)) {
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

    // Ephemeral room state (ECDH P-256 live session)
    let roomSalt = generateRoomSalt();
    let roomActive = false;
    let pendingDeleteAll = null; // { requesterId, requesterNick, createdAt }
    const inviteTokens = new Map(); // token -> { expiresAt, used, createdBy }

    // Host-only management credentials:
    // - hostToken: direct localhost / USB forward only
    // - hostPin (6-digit) & hostAccessKey (256-bit): lets the server owner open
    //   the app from another phone's browser with zero installation over HTTPS
    const hostToken = crypto.randomBytes(24).toString('base64url');
    const hostTokenDigest = hashToken(hostToken);
    let hostPin = generateHostPin();
    let hostPinDigest = hashToken(hostPin);
    let failedPinAttempts = 0;
    const hostAccessKey = crypto.randomBytes(32).toString('base64url');
    const hostAccessKeyDigest = hashToken(hostAccessKey);
    const remoteHostSessions = new Map(); // socketId -> Buffer(sha256(sessionToken))

    // Auto-shutdown connection lifecycle tracking
    let activeSocketCount = 0;
    let hadAnyClient = false;
    let autoShutdownTimer = null;
    let isShuttingDown = false;
    let shutdownPromise = null;

    function hasMatchingRemoteHostSession(providedToken) {
        if (typeof providedToken !== 'string' || providedToken.length < 24 || remoteHostSessions.size === 0) {
            return false;
        }
        const candidate = hashToken(providedToken);
        for (const digest of remoteHostSessions.values()) {
            if (constantTimeDigestEquals(candidate, digest)) {
                return true;
            }
        }
        return false;
    }

    function verifyHostApiRequest(req, res, optionsArg = {}) {
        const requireShutdownEnabled = Boolean(optionsArg.requireShutdownEnabled);
        const allowRemoteHostSession = Boolean(optionsArg.allowRemoteHostSession);

        if (requireShutdownEnabled && disableHttpShutdown) {
            res.status(403).json({ ok: false, error: 'HTTP shutdown is disabled.' });
            return false;
        }

        const fetchSite = req.get('sec-fetch-site');
        if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
            res.status(403).json({ ok: false, error: 'Cross-site host request rejected.' });
            return false;
        }

        let provided = req.get('x-host-token') || req.get('x-shutdown-token') || '';
        if (!provided && req.body && typeof req.body === 'object' && typeof req.body.token === 'string') {
            provided = req.body.token;
        }
        if (typeof provided !== 'string' || provided.length === 0) {
            res.status(403).json({ ok: false, error: 'Invalid host token.' });
            return false;
        }

        if (isTrustedLocalRequest(req, false) && constantTimeDigestEquals(hashToken(provided), hostTokenDigest)) {
            return true;
        }

        if (allowRemoteHostSession && hasMatchingRemoteHostSession(provided)) {
            return true;
        }

        res.status(403).json({ ok: false, error: 'Host controls require valid host authorization.' });
        return false;
    }

    function isLocalSocket(socket) {
        const headers = (socket.handshake && socket.handshake.headers) || {};
        const addr = (socket.conn && socket.conn.remoteAddress) ||
            (socket.handshake && socket.handshake.address) || '';
        return isTrustedLocalHeaders(addr, headers);
    }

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
            hasRoom: roomActive,
            userCount: getRoomSockets().length,
            maxUsers: MAX_ROOM_USERS,
            roomSalt,
            publicUrl: activePublicUrl,
            tunnelProvider: activeTunnelProvider,
        });
    }

    function resetRoomState(reason) {
        store.deleteAllMessages();
        roomActive = false;
        roomSalt = generateRoomSalt();
        inviteTokens.clear();
        remoteHostSessions.clear();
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
                log('[lifecycle] All windows closed. Shutting down server and tunnel cleanly...');
                shutdown('all-clients-closed');
            }
        }, shutdownGraceMs);
        if (typeof autoShutdownTimer.unref === 'function') {
            autoShutdownTimer.unref();
        }
    }

    async function startTunnel() {
        if (activePublicUrl && activeTunnelProvider === 'custom') {
            return { url: activePublicUrl, host: allowedPublicHost, provider: 'custom' };
        }
        const info = await tunnelManager.start(boundPort);
        activePublicUrl = info.url;
        allowedPublicHost = info.host;
        activeTunnelProvider = info.provider;
        broadcastRoomStatus();
        return info;
    }

    async function stopTunnel() {
        await tunnelManager.stop();
        activePublicUrl = staticPublic.url;
        allowedPublicHost = staticPublic.host;
        activeTunnelProvider = staticPublic.url ? 'custom' : null;
        broadcastRoomStatus();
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
            publicUrl: activePublicUrl,
        });
    });

    app.get('/api/room-info', (req, res) => {
        const participants = getRoomParticipants();
        const isLocal = isTrustedLocalRequest(req, false);
        const canShutdown = isLocal && !disableHttpShutdown;
        const requiresHostAuth = !isLocal && allowedPublicHost !== null;

        res.json({
            hasRoom: roomActive,
            userCount: participants.length,
            maxUsers: MAX_ROOM_USERS,
            roomSalt,
            mode: 'ecdh',
            publicUrl: activePublicUrl,
            tunnelProvider: activeTunnelProvider,
            isHost: isLocal,
            requiresHostAuth,
            canShutdown,
            canManageTunnel: isLocal && activeTunnelProvider !== 'custom',
            hostToken: isLocal ? hostToken : null,
            shutdownToken: canShutdown ? hostToken : null,
        });
    });

    app.post('/api/tunnel/start', async (req, res) => {
        if (!verifyHostApiRequest(req, res, { requireShutdownEnabled: false, allowRemoteHostSession: false })) return;
        try {
            const info = await startTunnel();
            res.json({ ok: true, publicUrl: info.url, provider: info.provider });
        } catch (err) {
            res.status(502).json({ ok: false, error: err.message || 'Failed to start HTTPS tunnel.' });
        }
    });

    app.post('/api/tunnel/stop', async (req, res) => {
        if (!verifyHostApiRequest(req, res, { requireShutdownEnabled: false, allowRemoteHostSession: false })) return;
        try {
            await stopTunnel();
            res.json({ ok: true, publicUrl: activePublicUrl, provider: activeTunnelProvider });
        } catch (err) {
            res.status(500).json({ ok: false, error: err.message || 'Failed to stop HTTPS tunnel.' });
        }
    });

    app.post('/api/shutdown', (req, res) => {
        if (!verifyHostApiRequest(req, res, { requireShutdownEnabled: true, allowRemoteHostSession: true })) return;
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
        const wasCreator = Boolean(socket.data.isCreator);
        socket.data.joined = false;
        socket.data.isCreator = false;
        socket.data.isAuthenticatedHost = false;
        socket.data.publicKey = null;
        remoteHostSessions.delete(socket.id);
        if (voluntary && socket.rooms.has(CHAT_ROOM)) {
            socket.leave(CHAT_ROOM);
        }

        if (pendingDeleteAll) {
            pendingDeleteAll = null;
            socket.to(CHAT_ROOM).emit('delete_all_cancelled');
        }

        // Invalidate all unused invites & wipe ephemeral ciphertexts on every leave
        inviteTokens.clear();
        store.deleteAllMessages();

        const remainingSockets = getRoomSockets();

        // If the room creator/host leaves while a public tunnel is active, close the room
        // so a remote guest can never take over the host's public tunnel room.
        if (wasCreator && allowedPublicHost !== null && remainingSockets.length > 0) {
            for (const rem of remainingSockets) {
                rem.data.joined = false;
                rem.data.publicKey = null;
                rem.leave(CHAT_ROOM);
                rem.emit('room_closed_by_host', { nickname: nick });
            }
            resetRoomState('host-left-public-room');
            return;
        }

        const remainingParticipants = getRoomParticipants();
        socket.to(CHAT_ROOM).emit('user_left', {
            id: socket.id,
            nickname: nick,
            participants: remainingParticipants,
        });

        log(`[room] ${nick} (${socket.id}) ${voluntary ? 'left' : 'disconnected'}. Remaining: ${remainingParticipants.length}`);

        if (remainingSockets.length === 0) {
            resetRoomState(voluntary ? 'room-empty-after-quit' : 'room-empty-after-disconnect');
        } else {
            // Force fresh ECDH keypair rotation before any new peer can join
            for (const rem of remainingSockets) {
                rem.data.publicKey = null;
                rem.data.isCreator = true;
            }
            roomSalt = generateRoomSalt();
            socket.to(CHAT_ROOM).emit('room_salt_rotated', { roomSalt });
            broadcastRoomStatus();
        }
    }

    function getClientRateKey(socket, action) {
        const rule = RATE_LIMITS[action];
        if (rule && rule.scope === 'ip') {
            if (isLocalSocket(socket)) {
                const localAddr = (socket.handshake && socket.handshake.address) || '127.0.0.1';
                return `local:${localAddr}`;
            }
            const headers = (socket.handshake && socket.handshake.headers) || {};
            const cfIp = typeof headers['cf-connecting-ip'] === 'string' ? headers['cf-connecting-ip'].trim() : '';
            if (cfIp) return `remote:${cfIp}`;
            const xff = typeof headers['x-forwarded-for'] === 'string' ? headers['x-forwarded-for'].split(',')[0].trim() : '';
            if (xff) return `remote:${xff}`;
            return `tunnel:${socket.id}`;
        }
        return socket.id;
    }

    io.on('connection', (socket) => {
        activeSocketCount++;
        hadAnyClient = true;
        cancelAutoShutdownTimer();
        log(`[socket] Connected: ${socket.id} (active: ${activeSocketCount})`);

        socket.on('create_room', (data, callback) => {
            if (typeof callback !== 'function') return;
            if (!rateLimiter.consume(getClientRateKey(socket, 'auth'), 'auth')) {
                callback({ success: false, error: 'Too many attempts. Please wait a minute.', code: 'RATE_LIMITED' });
                return;
            }

            if (socket.data.joined) {
                callback({ success: false, error: 'Already in the room.', code: 'ALREADY_JOINED' });
                return;
            }

            if (!data || typeof data !== 'object') {
                callback({ success: false, error: 'Invalid room creation request.', code: 'INVALID_REQUEST' });
                return;
            }

            const { nickname, publicKey, roomSalt: clientSalt, hostPin: providedPin, hostKey: providedHostKey } = data;
            let remoteHostAuthenticated = false;

            // When exposed over a public HTTPS tunnel, remote browser hosts must present
            // either the Termux 6-digit Host PIN or the 256-bit ?host= access key.
            if (allowedPublicHost !== null && !isLocalSocket(socket)) {
                const normalizedPin = normalizeHostPin(providedPin);
                const hasKey = typeof providedHostKey === 'string' && providedHostKey.length >= 24;
                const hasPin = normalizedPin.length > 0;

                if (!hasKey && !hasPin) {
                    callback({
                        success: false,
                        error: 'Oda kurmak için sunucudaki 6 haneli Sahip Kodunu (PIN) veya ?host= bağlantısını kullanın.',
                        code: 'HOST_AUTH_REQUIRED',
                    });
                    return;
                }

                if (!rateLimiter.consume(getClientRateKey(socket, 'hostAuth'), 'hostAuth')) {
                    callback({
                        success: false,
                        error: 'Çok fazla hatalı sahip kodu denemesi. 5 dakika sonra tekrar deneyin.',
                        code: 'RATE_LIMITED',
                    });
                    return;
                }

                const keyMatches = hasKey && constantTimeDigestEquals(hashToken(providedHostKey), hostAccessKeyDigest);
                const pinMatches = hasPin && /^\d{6}$/.test(normalizedPin) &&
                    constantTimeDigestEquals(hashToken(normalizedPin), hostPinDigest);

                if (!keyMatches && !pinMatches) {
                    if (hasPin) {
                        failedPinAttempts++;
                        if (failedPinAttempts >= MAX_GLOBAL_PIN_FAILURES) {
                            hostPin = generateHostPin();
                            hostPinDigest = hashToken(hostPin);
                            failedPinAttempts = 0;
                            log(`[security] Çok sayıda hatalı PIN denemesi — yeni Sahip Kodu (PIN): ${formatHostPin(hostPin)}`);
                        }
                    }
                    callback({
                        success: false,
                        error: 'Sahip kodu geçersiz. Sunucu ekranındaki güncel kodu kontrol edin.',
                        code: 'INVALID_HOST_AUTH',
                    });
                    return;
                }

                failedPinAttempts = 0;
                remoteHostAuthenticated = true;
            }

            if (clientSalt !== undefined && clientSalt !== roomSalt) {
                callback({
                    success: false,
                    error: 'Room session refreshed. Retrying...',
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

            if (!validateEcdhPublicKey(publicKey)) {
                callback({ success: false, error: 'Invalid ECDH P-256 public key.', code: 'INVALID_PUBLIC_KEY' });
                return;
            }

            if (roomActive || getRoomSockets().length > 0) {
                callback({
                    success: false,
                    error: 'An active room already exists. Join using a single-use invite link.',
                    code: 'INVITE_REQUIRED',
                });
                return;
            }

            roomActive = true;
            socket.data.nickname = userNick;
            socket.data.publicKey = publicKey;
            socket.data.isCreator = true;
            socket.data.isAuthenticatedHost = isLocalSocket(socket) || remoteHostAuthenticated;
            socket.data.joined = true;
            socket.join(CHAT_ROOM);

            let hostSessionToken = null;
            if (remoteHostAuthenticated) {
                hostSessionToken = crypto.randomBytes(24).toString('base64url');
                remoteHostSessions.set(socket.id, hashToken(hostSessionToken));
            }

            const participants = getRoomParticipants();
            broadcastRoomStatus();
            log(`[room] ECDH room created by ${userNick} (${socket.id}${remoteHostAuthenticated ? ', remote host' : ''}).`);

            callback({
                success: true,
                isCreator: true,
                socketId: socket.id,
                nickname: userNick,
                roomSalt,
                participants,
                publicUrl: activePublicUrl,
                hostSessionToken,
                canShutdown: (isLocalSocket(socket) || remoteHostAuthenticated) && !disableHttpShutdown,
            });
        });

        socket.on('update_public_key', (data, callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'Not in room.' });
                return;
            }
            if (getRoomSockets().length !== 1) {
                if (typeof callback === 'function') callback({ success: false, error: 'Key rotation is only permitted while waiting alone.' });
                return;
            }
            if (!data || typeof data !== 'object' || !validateEcdhPublicKey(data.publicKey)) {
                if (typeof callback === 'function') callback({ success: false, error: 'Invalid ECDH public key.' });
                return;
            }
            socket.data.publicKey = data.publicKey;
            if (typeof callback === 'function') callback({ success: true });
        });

        socket.on('create_invite', (callback) => {
            if (typeof callback !== 'function') return;
            if (!socket.rooms.has(CHAT_ROOM)) {
                callback({ success: false, error: 'Join the room first.', code: 'NOT_IN_ROOM' });
                return;
            }
            if (!socket.data.isCreator || (allowedPublicHost !== null && !isLocalSocket(socket) && !socket.data.isAuthenticatedHost)) {
                callback({ success: false, error: 'Only the room host can create invite links.', code: 'HOST_ONLY_INVITE' });
                return;
            }
            if (getRoomSockets().length >= MAX_ROOM_USERS) {
                callback({ success: false, error: 'Room is already full (2/2).', code: 'ROOM_FULL' });
                return;
            }
            if (!validateEcdhPublicKey(socket.data.publicKey)) {
                callback({ success: false, error: 'Rotating encryption key, please retry in a moment.', code: 'HOST_KEY_NOT_READY' });
                return;
            }
            if (!rateLimiter.consume(getClientRateKey(socket, 'invite'), 'invite')) {
                callback({ success: false, error: 'Too many invite requests. Wait a moment.', code: 'RATE_LIMITED' });
                return;
            }
            if (!roomActive) {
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
                publicUrl: activePublicUrl,
            });
        });

        socket.on('join_with_invite', (data, callback) => {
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

            const { token, nickname, publicKey, roomSalt: clientSalt } = data;
            cleanupExpiredInvites();

            if (clientSalt !== undefined && clientSalt !== roomSalt) {
                callback({
                    success: false,
                    error: 'Room session refreshed. Retrying...',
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

            if (!validateEcdhPublicKey(publicKey)) {
                callback({ success: false, error: 'Invalid ECDH P-256 public key.', code: 'INVALID_PUBLIC_KEY' });
                return;
            }

            const existingSockets = getRoomSockets();
            if (!roomActive || existingSockets.length === 0) {
                inviteTokens.delete(token);
                callback({ success: false, error: 'The room is no longer active.', code: 'INVITE_INVALID' });
                return;
            }

            if (existingSockets.length >= MAX_ROOM_USERS) {
                callback({ success: false, error: 'Room is full (maximum 2 users).', code: 'ROOM_FULL' });
                return;
            }

            if (isNicknameTakenInRoom(userNick)) {
                callback({ success: false, error: 'This nickname is already in use in this room.', code: 'NICKNAME_TAKEN' });
                return;
            }

            const hostSocket = existingSockets[0];
            if (!hostSocket || !validateEcdhPublicKey(hostSocket.data && hostSocket.data.publicKey)) {
                callback({ success: false, error: 'Host encryption key is not ready yet.', code: 'HOST_KEY_NOT_READY' });
                return;
            }

            // Consume single-use token only after every check succeeds
            invite.used = true;
            socket.data.nickname = userNick;
            socket.data.publicKey = publicKey;
            socket.data.joined = true;
            socket.join(CHAT_ROOM);

            const participants = getRoomParticipants();
            socket.to(CHAT_ROOM).emit('user_joined', {
                id: socket.id,
                nickname: userNick,
                publicKey,
                roomSalt,
                participants,
            });
            broadcastRoomStatus();

            log(`[room] ${userNick} (${socket.id}) joined via passwordless ECDH invite (${participants.length}/${MAX_ROOM_USERS}).`);

            callback({
                success: true,
                isCreator: false,
                socketId: socket.id,
                nickname: userNick,
                roomSalt,
                participants,
                peer: {
                    id: hostSocket.id,
                    nickname: hostSocket.data.nickname,
                    publicKey: hostSocket.data.publicKey,
                },
            });
        });

        socket.on('send_message', (rawPayload, callback) => {
            if (!socket.rooms.has(CHAT_ROOM)) {
                if (typeof callback === 'function') callback({ success: false, error: 'You have not joined a room.' });
                return;
            }

            if (getRoomSockets().length < 2) {
                if (typeof callback === 'function') {
                    callback({ success: false, error: 'Wait for your peer to join before sending live ECDH messages.' });
                }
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
                boundPort = typeof address === 'object' && address ? address.port : port;
                resolve({
                    host,
                    port: boundPort,
                    hostToken,
                    shutdownToken: hostToken,
                    hostPin: formatHostPin(hostPin),
                    hostAccessKey,
                });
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
            }, 2500);
            if (typeof forceTimer.unref === 'function') {
                forceTimer.unref();
            }

            // Always stop any managed HTTPS tunnel child process on shutdown
            tunnelManager.stop().catch(() => {}).finally(() => {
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
        startTunnel,
        stopTunnel,
        getState() {
            return {
                hasRoom: roomActive,
                roomSalt,
                activeSocketCount,
                roomUsers: getRoomSockets().length,
                pendingDeleteAll: Boolean(pendingDeleteAll),
                publicUrl: activePublicUrl,
                allowedPublicHost,
                tunnelProvider: activeTunnelProvider,
                hostToken,
                shutdownToken: hostToken,
                hostPin: formatHostPin(hostPin),
                hostAccessKey,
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
    const startTunnelOnBoot = args.has('--tunnel') || process.env.AUTO_TUNNEL === '1';

    const instance = createAppServer({
        host,
        port: parseNonNegativeInt(process.env.PORT, 3000),
        autoShutdown,
        onShutdown: () => {
            process.exit(0);
        },
    });

    instance.start().then(async ({ port }) => {
        console.log(`SecureChat Local running at http://${formatHttpHost(host)}:${port}`);
        if (startTunnelOnBoot && !instance.getState().publicUrl) {
            try {
                const tunnelInfo = await instance.startTunnel();
                const st = instance.getState();
                console.log(`Public HTTPS tunnel (${tunnelInfo.provider}): ${tunnelInfo.url}`);
                console.log(`Host PIN: ${st.hostPin}`);
                console.log(`Host URL: ${tunnelInfo.url}/?host=${st.hostAccessKey}`);
            } catch (err) {
                console.error(`Failed to start tunnel: ${err.message}`);
            }
        }
        if (host === '0.0.0.0') {
            const lanIp = getLanIPv4();
            if (lanIp) {
                console.log(`LAN address: http://${lanIp}:${port}`);
            }
        }
        if (autoShutdown) {
            console.log('Auto-shutdown enabled: server and tunnel will exit cleanly after the last window closes.');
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
    validateEcdhPublicKey,
    sanitizeNickname,
    isLoopbackAddress,
    isTrustedLocalRequest,
    getLanIPv4,
    formatHttpHost,
};
