/**
 * public/chat.js
 * Client integration for SecureChat Local (v2.1):
 * - Passwordless single-use invite links (?invite=<token>, zero secrets in URL)
 * - Ephemeral browser-to-browser ECDH (P-256) handshake + SAS verification
 * - On-demand HTTPS remote tunnel toggle for phone & cross-location access
 * - 4-theme switcher (Warm Paper, Warm Charcoal, Uranium Pistachio, Pitch Black)
 */

'use strict';

const socket = io({ autoConnect: true, reconnectionAttempts: 5 });

// DOM Elements
const loginOverlay = document.getElementById('loginOverlay');
const loginHeading = document.getElementById('loginHeading');
const loginSubtitle = document.getElementById('loginSubtitle');
const cryptoWarning = document.getElementById('cryptoWarning');
const entryTunnelBanner = document.getElementById('entryTunnelBanner');
const entryTunnelText = document.getElementById('entryTunnelText');
const entryTunnelBtn = document.getElementById('entryTunnelBtn');
const loginForm = document.getElementById('loginForm');
const nicknameInput = document.getElementById('nicknameInput');
const hostPinGroup = document.getElementById('hostPinGroup');
const hostPinInput = document.getElementById('hostPinInput');
const joinBtn = document.getElementById('joinBtn');

const statusBadge = document.getElementById('statusBadge');
const statusText = document.getElementById('statusText');
const fingerprintChip = document.getElementById('fingerprintChip');
const fingerprintText = document.getElementById('fingerprintText');
const headerTunnelBtn = document.getElementById('headerTunnelBtn');
const headerTunnelLabel = document.getElementById('headerTunnelLabel');
const copyInviteBtn = document.getElementById('copyInviteBtn');
const muteBtn = document.getElementById('muteBtn');
const muteIconOn = document.getElementById('muteIconOn');
const muteIconOff = document.getElementById('muteIconOff');
const themeBtn = document.getElementById('themeBtn');
const headerThemeMenu = document.getElementById('headerThemeMenu');
const entryThemeBtn = document.getElementById('entryThemeBtn');
const entryThemeMenu = document.getElementById('entryThemeMenu');
const shutdownBtn = document.getElementById('shutdownBtn');

const chatContainer = document.getElementById('chatContainer');
const typingBar = document.getElementById('typingBar');
const actionsBtn = document.getElementById('actionsBtn');
const actionsMenu = document.getElementById('actionsMenu');
const emojiBtn = document.getElementById('emojiBtn');
const emojiPopover = document.getElementById('emojiPopover');
const emojiGrid = document.getElementById('emojiGrid');
const messageInput = document.getElementById('messageInput');
const sendMessageBtn = document.getElementById('sendMessageBtn');
const toastEl = document.getElementById('toast');

const deleteAllModal = document.getElementById('deleteAllModal');
const deleteAllMsg = document.getElementById('deleteAllMsg');
const deleteAllAccept = document.getElementById('deleteAllAccept');
const deleteAllReject = document.getElementById('deleteAllReject');

const shutdownModal = document.getElementById('shutdownModal');
const shutdownCancel = document.getElementById('shutdownCancel');
const shutdownConfirm = document.getElementById('shutdownConfirm');

const ACK_TIMEOUT_MS = 8000;
const VALID_THEMES = ['paper', 'charcoal', 'uranium', 'void'];

const EMOJI_SHORTCUTS = {
    ':smile:': '😄', ':grin:': '😁', ':laugh:': '😂', ':wink:': '😉',
    ':cool:': '😎', ':thinking:': '🤔', ':cry:': '😢', ':party:': '🥳',
    ':heart:': '❤️', ':thumbsup:': '👍', ':thumbsdown:': '👎', ':ok:': '👌',
    ':clap:': '👏', ':pray:': '🙏', ':wave:': '👋', ':fire:': '🔥',
    ':star:': '⭐', ':sparkles:': '✨', ':rocket:': '🚀', ':check:': '✅',
    ':x:': '❌', ':warning:': '⚠️', ':lock:': '🔒', ':key:': '🔑',
    ':coffee:': '☕',
};

const COMMON_EMOJIS = [
    '😀', '😁', '😂', '😄', '😊', '😉', '😍', '😎',
    '🤔', '😢', '🥳', '😴', '👍', '👎', '👌', '👏',
    '🙏', '👋', '🤝', '🫶', '❤️', '🔥', '⭐', '✨',
    '🎉', '🚀', '💡', '✅', '❌', '⚠️', '🔒', '☕',
];

// Session State (RAM-only)
let isJoined = false;
let isJoining = false;
let isSending = false;
let isTunnelBusy = false;
let mySocketId = null;
let myNickname = null;
let activeRoomSalt = null;
let pendingInviteToken = null;
let pendingHostKey = null;
let activeHostSessionToken = null;
let latestInviteUrl = null;
let serverInfo = {
    hasRoom: false,
    userCount: 0,
    maxUsers: 2,
    roomSalt: null,
    publicUrl: null,
    tunnelProvider: null,
    isHost: false,
    requiresHostAuth: false,
    canShutdown: false,
    canManageTunnel: false,
    hostToken: null,
};

let lastMessageSender = null;
let lastMessageType = null;
let lastMessageGroupElement = null;
let toastTimer = null;
let typingTimeout = null;
let isCurrentlyTyping = false;

// ==========================================================================
// Notification Manager
// ==========================================================================

class NotificationManager {
    constructor() {
        this.audioAlertsEnabled = true;
        this.newMessageCount = 0;
        this.originalTitle = document.title;
        this.blinkInterval = null;
        this.audioContext = null;
    }

    async requestPermissions() {
        if ('Notification' in window && Notification.permission === 'default') {
            try {
                await Notification.requestPermission();
            } catch {
                // Ignore blocked prompts
            }
        }
    }

    onNewMessage(senderNick) {
        if (document.hasFocus()) return;

        this.newMessageCount++;
        document.title = `(${this.newMessageCount}) ${this.originalTitle}`;
        if (!this.blinkInterval) {
            let showCount = false;
            this.blinkInterval = setInterval(() => {
                document.title = showCount
                    ? `(${this.newMessageCount}) ${this.originalTitle}`
                    : this.originalTitle;
                showCount = !showCount;
            }, 900);
        }

        if ('Notification' in window && Notification.permission === 'granted') {
            try {
                new Notification('SecureChat Local', {
                    body: `${senderNick} yeni şifreli mesaj gönderdi`,
                    tag: 'securechat-message',
                });
            } catch {
                // Ignore notification errors
            }
        }

        if (this.audioAlertsEnabled) {
            this.playChime();
        }
    }

    clearTabNotification() {
        this.newMessageCount = 0;
        if (this.blinkInterval) {
            clearInterval(this.blinkInterval);
            this.blinkInterval = null;
        }
        document.title = this.originalTitle;
    }

    playChime() {
        try {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtx) return;
            if (!this.audioContext) this.audioContext = new AudioCtx();
            const ctx = this.audioContext;
            if (ctx.state === 'suspended') ctx.resume();

            [{ freq: 784, t: 0 }, { freq: 587, t: 0.12 }].forEach(({ freq, t }) => {
                const osc = ctx.createOscillator();
                const gain = ctx.createGain();
                osc.connect(gain);
                gain.connect(ctx.destination);
                osc.type = 'sine';
                osc.frequency.value = freq;
                const start = ctx.currentTime + t;
                gain.gain.setValueAtTime(0, start);
                gain.gain.linearRampToValueAtTime(0.16, start + 0.01);
                gain.gain.exponentialRampToValueAtTime(0.001, start + 0.22);
                osc.start(start);
                osc.stop(start + 0.22);
            });
        } catch {
            // Audio unavailable
        }
    }
}

const notificationManager = new NotificationManager();

// ==========================================================================
// 4-Theme Manager (paper, charcoal, uranium, void)
// ==========================================================================

const THEME_STORAGE_KEY = 'securechat_theme';

function normalizeThemeName(raw) {
    if (raw === 'light') return 'paper';
    if (raw === 'dark') return 'charcoal';
    if (VALID_THEMES.includes(raw)) return raw;
    return null;
}

function applyTheme(themeName) {
    const resolved = normalizeThemeName(themeName) || 'paper';
    document.documentElement.setAttribute('data-theme', resolved);

    document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
        const active = btn.dataset.themeChoice === resolved;
        btn.classList.toggle('is-selected', active);
        btn.setAttribute('aria-checked', active ? 'true' : 'false');
    });

    try {
        localStorage.setItem(THEME_STORAGE_KEY, resolved);
    } catch {
        // Ignore storage restrictions
    }
}

function initTheme() {
    let saved = null;
    try {
        saved = normalizeThemeName(localStorage.getItem(THEME_STORAGE_KEY));
    } catch {
        saved = null;
    }
    if (saved) {
        applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
        applyTheme('charcoal');
    } else {
        applyTheme('paper');
    }
}

document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
    btn.addEventListener('click', () => {
        applyTheme(btn.dataset.themeChoice);
        closePopovers();
    });
});

entryThemeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const willOpen = entryThemeMenu.classList.contains('hidden');
    closePopovers();
    if (willOpen) {
        entryThemeMenu.classList.remove('hidden');
        entryThemeBtn.setAttribute('aria-expanded', 'true');
    }
});

themeBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const willOpen = headerThemeMenu.classList.contains('hidden');
    closePopovers();
    if (willOpen) {
        headerThemeMenu.classList.remove('hidden');
        themeBtn.setAttribute('aria-expanded', 'true');
    }
});

initTheme();

// ==========================================================================
// Passwordless Invite URL Parsing (?invite=<token> ONLY, zero password in URL)
// ==========================================================================

function parseInviteFromLocation() {
    const params = new URLSearchParams(window.location.search);
    const inviteToken = params.get('invite');
    const hostKey = params.get('host');
    if (inviteToken) {
        pendingInviteToken = inviteToken;
    } else if (hostKey) {
        pendingHostKey = hostKey;
    }
    if ((inviteToken || hostKey || window.location.hash) && window.history && window.history.replaceState) {
        window.history.replaceState({}, document.title, window.location.pathname);
    }
}

parseInviteFromLocation();

// ==========================================================================
// UI Helpers & Remote Tunnel Controls
// ==========================================================================

function showToast(message, duration = 3600, variant = 'error') {
    toastEl.textContent = message;
    toastEl.className = `toast is-visible toast--${variant}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
        toastEl.classList.remove('is-visible');
    }, duration);
}

function updateStatus(mode, label) {
    statusBadge.className = 'status-pill';
    if (mode === 'ready') {
        statusBadge.classList.add('is-ready');
        statusText.textContent = label || 'E2EE Aktif';
    } else if (mode === 'waiting') {
        statusBadge.classList.add('is-waiting');
        statusText.textContent = label || 'Karşı taraf bekleniyor (1/2)';
    } else {
        statusBadge.classList.add('is-offline');
        statusText.textContent = label || 'Bağlı değil';
    }
}

function updateTunnelUI() {
    const hasPublic = Boolean(serverInfo.publicUrl);
    const canManage = Boolean(serverInfo.canManageTunnel);

    // Entry screen tunnel banner (visible only to direct host)
    entryTunnelBanner.classList.toggle('hidden', !serverInfo.isHost);
    entryTunnelBanner.classList.toggle('is-live', hasPublic);
    if (hasPublic) {
        entryTunnelText.textContent = `HTTPS: ${serverInfo.publicUrl}`;
        entryTunnelBtn.textContent = isTunnelBusy ? 'Kapatılıyor...' : 'Tüneli Kapat';
    } else {
        entryTunnelText.textContent = 'Yalnızca yerel erişim';
        entryTunnelBtn.textContent = isTunnelBusy ? 'Açılıyor...' : 'Uzak Link Aç';
    }
    entryTunnelBtn.classList.toggle('hidden', !canManage);
    entryTunnelBtn.disabled = isTunnelBusy;

    // Chat header tunnel button (visible to host)
    headerTunnelBtn.classList.toggle('hidden', !canManage);
    headerTunnelBtn.classList.toggle('is-tunnel-live', hasPublic);
    headerTunnelBtn.disabled = isTunnelBusy;
    if (isTunnelBusy) {
        headerTunnelLabel.textContent = hasPublic ? 'Kapanıyor...' : 'Açılıyor...';
    } else if (hasPublic) {
        headerTunnelLabel.textContent = 'Uzak HTTPS';
        headerTunnelBtn.title = `Aktif uzak HTTPS adresi: ${serverInfo.publicUrl} — kapatmak için tıklayın`;
    } else {
        headerTunnelLabel.textContent = 'Uzak Link Aç';
        headerTunnelBtn.title = 'Telefon ve başka lokasyonlardan bağlanmak için geçici HTTPS tüneli aç';
    }

    // Refresh empty room card if visible so the new HTTPS link appears immediately
    if (document.getElementById('emptyRoomCard')) {
        renderEmptyRoomCard();
    }
}

async function toggleRemoteTunnel() {
    if (isTunnelBusy || !serverInfo.hostToken || !serverInfo.canManageTunnel) return;

    const stopping = Boolean(serverInfo.publicUrl);
    const endpoint = stopping ? '/api/tunnel/stop' : '/api/tunnel/start';
    isTunnelBusy = true;
    updateTunnelUI();

    try {
        const res = await fetch(endpoint, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Host-Token': serverInfo.hostToken,
            },
            body: JSON.stringify({ token: serverInfo.hostToken }),
        });
        const data = await res.json().catch(() => null);
        if (!res.ok || !data || !data.ok) {
            throw new Error(data?.error || 'Tünel işlemi başarısız oldu.');
        }

        serverInfo.publicUrl = data.publicUrl || null;
        serverInfo.tunnelProvider = data.provider || null;
        if (stopping) {
            showToast('Uzak HTTPS tüneli kapatıldı.', 3200, 'info');
        } else {
            showToast(`Uzak HTTPS hazır (${data.provider}): artık telefondan/her yerden bağlanılabilir.`, 4800, 'success');
        }
    } catch (err) {
        showToast(err.message || 'Uzak HTTPS tüneli açılamadı.');
    } finally {
        isTunnelBusy = false;
        updateTunnelUI();
    }
}

entryTunnelBtn.addEventListener('click', toggleRemoteTunnel);
headerTunnelBtn.addEventListener('click', toggleRemoteTunnel);

function setComposerEnabled(enabled, customPlaceholder) {
    messageInput.disabled = !enabled;
    sendMessageBtn.disabled = !enabled;
    emojiBtn.disabled = !enabled;
    // Allow Actions menu (e.g. /quit) whenever joined in a room
    actionsBtn.disabled = !isJoined;
    messageInput.placeholder = customPlaceholder || (enabled
        ? 'Şifreli mesaj yazın...'
        : 'Karşı taraf katıldığında ECDH şifreleme otomatik kurulacak...');
}

function updateRoomStatusFromParticipants(participants) {
    const list = Array.isArray(participants) ? participants : [];
    const peer = list.find((p) => p.id !== mySocketId);
    const hasSpace = list.length < serverInfo.maxUsers;

    copyInviteBtn.classList.toggle('hidden', !isJoined || !hasSpace);

    if (peer && CryptoService.isE2EEReady()) {
        updateStatus('ready', `ECDH · ${peer.nickname}`);
        fingerprintText.textContent = CryptoService.getFingerprint() || '';
        fingerprintChip.classList.toggle('hidden', !CryptoService.getFingerprint());
        setComposerEnabled(true);
        removeEmptyRoomCard();
    } else if (peer) {
        updateStatus('waiting', `El sıkışılıyor · ${peer.nickname}`);
        setComposerEnabled(false, 'ECDH şifreleme anahtarı kuruluyor...');
    } else {
        updateStatus('waiting', 'Karşı taraf bekleniyor (1/2)');
        fingerprintChip.classList.add('hidden');
        fingerprintText.textContent = '';
        setComposerEnabled(false);
    }
}

function autoResizeTextarea() {
    messageInput.style.height = 'auto';
    messageInput.style.height = `${Math.min(messageInput.scrollHeight, 132)}px`;
}

function formatSmartTime(isoString) {
    if (!isoString) return 'Şimdi';
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return 'Şimdi';
    const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
    if (diffSec < 15) return 'Şimdi';
    if (diffSec < 60) return `${diffSec}sn`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}dk`;
    return d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
}

function formatFullDateTime(isoString) {
    if (!isoString) return '';
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleString('tr-TR', {
        day: '2-digit',
        month: 'short',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
    });
}

function processEmojiShortcuts(text) {
    return text.replace(/:[a-z_]+:/g, (match) => EMOJI_SHORTCUTS[match] ?? match);
}

function closePopovers() {
    actionsMenu.classList.add('hidden');
    actionsBtn.setAttribute('aria-expanded', 'false');
    emojiPopover.classList.add('hidden');
    emojiBtn.setAttribute('aria-expanded', 'false');
    headerThemeMenu.classList.add('hidden');
    themeBtn.setAttribute('aria-expanded', 'false');
    entryThemeMenu.classList.add('hidden');
    entryThemeBtn.setAttribute('aria-expanded', 'false');
}

function refreshEntryMode() {
    const cryptoReady = CryptoService.isAvailable();
    cryptoWarning.classList.toggle('hidden', cryptoReady);

    const hasInvite = Boolean(pendingInviteToken);
    const hasHostKey = Boolean(pendingHostKey);
    const isFull = serverInfo.userCount >= serverInfo.maxUsers;
    const needsRemotePin = !hasInvite && !hasHostKey && !serverInfo.hasRoom && Boolean(serverInfo.requiresHostAuth);

    let allowSubmit = cryptoReady && !isJoining;
    hostPinGroup.classList.toggle('hidden', !needsRemotePin);
    hostPinInput.required = needsRemotePin;

    if (hasInvite) {
        loginHeading.textContent = 'Davetle Güvenli Katılım';
        loginSubtitle.textContent = 'Parolasız tek kullanımlık davet algılandı. Görünen adınızı yazın; ECDH (P-256) anahtarı otomatik kurulacak.';
        if (!isJoining) joinBtn.textContent = 'Odaya Katıl';
    } else if (isFull) {
        loginHeading.textContent = 'Oda Şu An Dolu (2/2)';
        loginSubtitle.textContent = 'İki kişilik canlı oturum aktif. Katılımcılardan biri ayrıldığında yeni davet oluşturulabilir.';
        if (!isJoining) joinBtn.textContent = 'Oda Dolu';
        allowSubmit = false;
    } else if (serverInfo.hasRoom) {
        loginHeading.textContent = 'Aktif Oda Bulundu';
        loginSubtitle.textContent = 'Mevcut odaya katılmak için oda sahibinin tek kullanımlık davet bağlantısını açın.';
        if (!isJoining) joinBtn.textContent = 'Davet Gerekli';
        allowSubmit = false;
    } else if (hasHostKey) {
        loginHeading.textContent = 'Oda Sahibi Girişi';
        loginSubtitle.textContent = 'Tek-tık sahip bağlantısı algılandı. Görünen adınızı yazıp şifreli odayı başlatın.';
        if (!isJoining) joinBtn.textContent = 'Şifreli Oda Oluştur';
    } else if (needsRemotePin) {
        loginHeading.textContent = 'Sunucu Sahibi Girişi';
        loginSubtitle.textContent = 'Termux ekranındaki 6 haneli Sahip Kodunu girerek bu tarayıcıdan oda açabilir ve arkadaşınızı parolasız davet edebilirsiniz.';
        if (!isJoining) joinBtn.textContent = 'Şifreli Oda Oluştur';
    } else {
        loginHeading.textContent = 'Yeni Şifreli Oda Kur';
        loginSubtitle.textContent = 'Parola gerektirmez. Odayı açıp tek kullanımlık davet linkini paylaşın; iki tarayıcı ECDH (P-256) ile doğrudan şifreli bağlanır.';
        if (!isJoining) joinBtn.textContent = 'Şifreli Oda Oluştur';
    }

    joinBtn.disabled = !allowSubmit;
    shutdownBtn.classList.toggle('hidden', !(serverInfo.canShutdown || activeHostSessionToken));
    updateTunnelUI();
}

async function fetchRoomInfo() {
    try {
        const res = await fetch('/api/room-info', { cache: 'no-store' });
        if (!res.ok) throw new Error('room-info failed');
        serverInfo = await res.json();
    } catch {
        serverInfo.roomSalt = null;
    }
    refreshEntryMode();
    return serverInfo;
}

// ==========================================================================
// DOM Message Rendering (strictly createElement + textContent + replaceChildren)
// ==========================================================================

function resetGroupTracking() {
    const groups = chatContainer.querySelectorAll('.message-group');
    if (groups.length === 0) {
        lastMessageSender = null;
        lastMessageType = null;
        lastMessageGroupElement = null;
        return;
    }
    const lastEl = groups[groups.length - 1];
    if (chatContainer.lastElementChild === lastEl) {
        lastMessageGroupElement = lastEl;
        lastMessageSender = lastEl.dataset.sender || null;
        lastMessageType = lastEl.classList.contains('sent') ? 'sent' : 'received';
    } else {
        lastMessageSender = null;
        lastMessageType = null;
        lastMessageGroupElement = null;
    }
}

function removeEmptyRoomCard() {
    const existing = document.getElementById('emptyRoomCard');
    if (existing) existing.remove();
}

function renderEmptyRoomCard() {
    removeEmptyRoomCard();
    const card = document.createElement('div');
    card.id = 'emptyRoomCard';
    card.className = 'empty-room-card';

    const title = document.createElement('h3');
    title.textContent = 'Oda hazır — karşı taraf bekleniyor';

    const desc = document.createElement('p');
    desc.textContent = serverInfo.publicUrl
        ? 'Uzak HTTPS tüneli açık! Aşağıdaki parolasız tek kullanımlık davet bağlantısını telefon veya başka lokasyondaki arkadaşınıza gönderin.'
        : 'Parolasız davet bağlantısını kopyalayın. Başka ağdan veya telefondan bağlanmak için önce "Uzak Erişim Aç (HTTPS)" düğmesine tıklayın.';

    card.append(title, desc);

    if (latestInviteUrl) {
        const inviteChip = document.createElement('div');
        inviteChip.id = 'inviteLinkOutput';
        inviteChip.className = 'empty-room-url';
        inviteChip.textContent = latestInviteUrl;
        inviteChip.title = 'Parolasız tek kullanımlık davet bağlantısı';
        card.appendChild(inviteChip);
    } else if (serverInfo.publicUrl) {
        const urlChip = document.createElement('div');
        urlChip.className = 'empty-room-url';
        urlChip.textContent = `HTTPS: ${serverInfo.publicUrl}`;
        card.appendChild(urlChip);
    }

    const actions = document.createElement('div');
    actions.className = 'empty-room-actions';

    const inviteAction = document.createElement('button');
    inviteAction.type = 'button';
    inviteAction.className = 'btn-secondary';
    inviteAction.textContent = 'Davet Bağlantısını Kopyala';
    inviteAction.addEventListener('click', createAndCopyInvite);
    actions.appendChild(inviteAction);

    if (serverInfo.canManageTunnel && !serverInfo.publicUrl) {
        const tunnelAction = document.createElement('button');
        tunnelAction.type = 'button';
        tunnelAction.className = 'btn-secondary';
        tunnelAction.disabled = isTunnelBusy;
        tunnelAction.textContent = isTunnelBusy ? 'Tünel açılıyor...' : 'Uzak Erişim Aç (HTTPS)';
        tunnelAction.addEventListener('click', toggleRemoteTunnel);
        actions.appendChild(tunnelAction);
    }

    card.appendChild(actions);
    chatContainer.appendChild(card);
}

function addSystemMessage(text) {
    const note = document.createElement('div');
    note.className = 'system-note';
    note.textContent = text;
    chatContainer.appendChild(note);
    chatContainer.scrollTop = chatContainer.scrollHeight;
    lastMessageSender = null;
    lastMessageType = null;
    lastMessageGroupElement = null;
}

function createLockIcon() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', '10');
    svg.setAttribute('height', '10');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('aria-hidden', 'true');

    const rect = document.createElementNS(ns, 'rect');
    rect.setAttribute('x', '4');
    rect.setAttribute('y', '11');
    rect.setAttribute('width', '16');
    rect.setAttribute('height', '10');
    rect.setAttribute('rx', '2');
    rect.setAttribute('stroke', 'currentColor');
    rect.setAttribute('stroke-width', '2');

    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', 'M8 11V7a4 4 0 0 1 8 0v4');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-width', '2');

    svg.append(rect, path);
    return svg;
}

function appendMessage(text, type, timestamp = null, senderNick = null, messageId = null) {
    removeEmptyRoomCard();
    const currentTs = timestamp || new Date().toISOString();
    const canContinue =
        Boolean(senderNick) &&
        senderNick === lastMessageSender &&
        type === lastMessageType &&
        lastMessageGroupElement &&
        lastMessageGroupElement.isConnected;

    const bubble = document.createElement('div');
    bubble.className = 'message-bubble';
    bubble.textContent = text;
    if (messageId !== null && messageId !== undefined) {
        bubble.dataset.msgId = String(messageId);
    }

    if (canContinue) {
        const list = lastMessageGroupElement.querySelector('.messages-list');
        if (list) list.appendChild(bubble);

        const timeEl = lastMessageGroupElement.querySelector('.message-time');
        if (timeEl) {
            timeEl.dataset.ts = currentTs;
            timeEl.textContent = formatSmartTime(currentTs);
        }
        const fullEl = lastMessageGroupElement.querySelector('.full-datetime');
        if (fullEl) fullEl.textContent = formatFullDateTime(currentTs);
    } else {
        const group = document.createElement('div');
        group.className = `message-group ${type}`;
        if (senderNick) group.dataset.sender = senderNick;

        if (senderNick) {
            const label = document.createElement('div');
            label.className = 'sender-label';
            label.textContent = type === 'sent' ? `${senderNick} (Sen)` : senderNick;
            group.appendChild(label);
        }

        const list = document.createElement('div');
        list.className = 'messages-list';
        list.appendChild(bubble);
        group.appendChild(list);

        const meta = document.createElement('div');
        meta.className = 'message-meta';

        const lockWrap = document.createElement('span');
        lockWrap.className = 'message-lock';
        lockWrap.title = 'ECDH (P-256) + AES-256-GCM uçtan uca şifreli';
        lockWrap.appendChild(createLockIcon());

        const timeEl = document.createElement('span');
        timeEl.className = 'message-time';
        timeEl.dataset.ts = currentTs;
        timeEl.textContent = formatSmartTime(currentTs);

        const fullEl = document.createElement('span');
        fullEl.className = 'full-datetime';
        fullEl.textContent = formatFullDateTime(currentTs);

        meta.append(lockWrap, timeEl, fullEl);
        group.appendChild(meta);
        chatContainer.appendChild(group);

        lastMessageSender = senderNick;
        lastMessageType = type;
        lastMessageGroupElement = group;
    }

    chatContainer.scrollTop = chatContainer.scrollHeight;
}

function removeLastBubbleByType(type, targetId = null) {
    if (targetId !== null && targetId !== undefined) {
        const exact = chatContainer.querySelector(`.message-group.${type} .message-bubble[data-msg-id="${CSS.escape(String(targetId))}"]`);
        if (exact) {
            const group = exact.closest('.message-group');
            exact.remove();
            if (group && group.querySelectorAll('.message-bubble').length === 0) {
                group.remove();
            }
            resetGroupTracking();
            return;
        }
    }

    const groups = chatContainer.querySelectorAll(`.message-group.${type}`);
    if (groups.length === 0) return;
    const lastGroup = groups[groups.length - 1];
    const bubbles = lastGroup.querySelectorAll('.message-bubble');
    if (bubbles.length > 1) {
        bubbles[bubbles.length - 1].remove();
    } else {
        lastGroup.remove();
    }
    resetGroupTracking();
}

// ==========================================================================
// Passwordless Invite Link Creation (?invite=<token>, ZERO secret in URL)
// ==========================================================================

function createAndCopyInvite() {
    if (!socket.connected || !isJoined) {
        showToast('Davet linki üretmek için önce bir odada olmalısınız.');
        return;
    }

    socket.timeout(ACK_TIMEOUT_MS).emit('create_invite', (err, response) => {
        if (err || !response || !response.success) {
            showToast(response?.error || 'Davet bağlantısı oluşturulamadı.');
            return;
        }

        const baseOrigin = response.publicUrl || serverInfo.publicUrl || window.location.origin;
        const inviteUrl = `${baseOrigin}${window.location.pathname}?invite=${encodeURIComponent(response.token)}`;
        latestInviteUrl = inviteUrl;
        if (document.getElementById('emptyRoomCard')) {
            renderEmptyRoomCard();
        }
        const isLocalOnly = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])/i.test(baseOrigin);

        const successMsg = isLocalOnly
            ? 'Yerel davet kopyalandı (parolasız). Başka ağ/telefon için "Uzak Link Aç" kullanın.'
            : 'Uzak HTTPS davet bağlantısı kopyalandı (parolasız, tek kullanımlık, 5 dk geçerli).';

        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(inviteUrl).then(() => {
                showToast(successMsg, 4600, 'success');
            }).catch(() => {
                window.prompt('Parolasız davet bağlantısını kopyalayın:', inviteUrl);
            });
        } else {
            window.prompt('Parolasız davet bağlantısını kopyalayın:', inviteUrl);
        }
    });
}

copyInviteBtn.addEventListener('click', createAndCopyInvite);

// ==========================================================================
// Session Reset & Teardown
// ==========================================================================

function leaveClientSession(systemNotice, options = {}) {
    isJoined = false;
    isJoining = false;
    isSending = false;
    mySocketId = null;
    myNickname = null;
    activeRoomSalt = null;
    activeHostSessionToken = null;
    latestInviteUrl = null;
    hostPinInput.value = '';
    CryptoService.clearKey();
    notificationManager.clearTabNotification();

    setComposerEnabled(false);
    closePopovers();
    deleteAllModal.classList.add('hidden');
    copyInviteBtn.classList.add('hidden');
    fingerprintChip.classList.add('hidden');
    fingerprintText.textContent = '';
    typingBar.textContent = '';

    chatContainer.replaceChildren();
    resetGroupTracking();
    updateStatus('offline', 'Bağlı değil');
    loginOverlay.classList.remove('hidden');

    if (systemNotice) {
        showToast(systemNotice, 3800, options.toastVariant || 'info');
    }

    if (!options.skipRoomFetch) {
        fetchRoomInfo();
    } else {
        refreshEntryMode();
    }
}

// ==========================================================================
// Socket Events & ECDH Handshake Lifecycle
// ==========================================================================

socket.on('connect_error', () => {
    isJoining = false;
    refreshEntryMode();
    showToast('Sunucuya bağlanılamadı. Sunucunun açık olduğundan emin olun.');
});

socket.on('disconnect', () => {
    if (isJoined) {
        leaveClientSession('Sunucu bağlantısı kesildi.');
    } else if (isJoining) {
        isJoining = false;
        refreshEntryMode();
    }
});

socket.on('room_info_changed', (info) => {
    if (!info) return;
    serverInfo = {
        ...serverInfo,
        hasRoom: Boolean(info.hasRoom),
        userCount: Number(info.userCount || 0),
        maxUsers: Number(info.maxUsers || 2),
        roomSalt: info.roomSalt || serverInfo.roomSalt,
        publicUrl: info.publicUrl !== undefined ? info.publicUrl : serverInfo.publicUrl,
        tunnelProvider: info.tunnelProvider !== undefined ? info.tunnelProvider : serverInfo.tunnelProvider,
    };
    if (!isJoined) {
        refreshEntryMode();
    } else {
        updateTunnelUI();
    }
});

socket.on('server_shutting_down', () => {
    if (socket.io && socket.io.opts) {
        socket.io.opts.reconnection = false;
    }
    leaveClientSession('Sunucu ve tünel kapatıldı. Bu pencereyi güvenle kapatabilirsiniz.', {
        skipRoomFetch: true,
        toastVariant: 'success',
    });
});

socket.on('room_salt_rotated', ({ roomSalt }) => {
    if (roomSalt) {
        activeRoomSalt = roomSalt;
        serverInfo.roomSalt = roomSalt;
    }
});

socket.on('user_joined', async (data) => {
    if (!isJoined || !data) return;
    latestInviteUrl = null;
    addSystemMessage(`${data.nickname || 'Katılımcı'} odaya katıldı. ECDH (P-256) anahtarı kuruluyor...`);

    try {
        const salt = data.roomSalt || activeRoomSalt || serverInfo.roomSalt;
        activeRoomSalt = salt;
        const session = await CryptoService.completePeerHandshake(data.publicKey, salt);
        updateRoomStatusFromParticipants(data.participants);
        addSystemMessage(`ECDH şifreleme aktif — Güvenlik kodu: ${session.fingerprint} (karşı tarafla doğrulayın).`);
        messageInput.focus();
    } catch (err) {
        console.error('ECDH handshake failed on host:', err);
        CryptoService.clearSessionKey();
        showToast('ECDH anahtar el sıkışması başarısız oldu.');
        updateRoomStatusFromParticipants(data.participants);
    }
});

socket.on('room_closed_by_host', (data) => {
    leaveClientSession(`${data?.nickname || 'Oda sahibi'} odayı kapattı. Tüm anahtarlar ve mesajlar temizlendi.`);
});

socket.on('user_left', async (data) => {
    typingBar.textContent = '';
    latestInviteUrl = null;
    CryptoService.clearSessionKey();
    addSystemMessage(`${data.nickname || 'Katılımcı'} odadan ayrıldı. Geçici ECDH oturum anahtarı bellekten silindi.`);

    // Rotate local ECDH keypair and await server ACK before re-enabling invites
    copyInviteBtn.disabled = true;
    if (isJoined && CryptoService.isAvailable()) {
        try {
            const freshPubKey = await CryptoService.initLocalIdentity();
            await emitWithTimeout('update_public_key', { publicKey: freshPubKey });
        } catch (err) {
            console.error('Failed to rotate local ECDH identity:', err);
            showToast('Yeni ECDH anahtarı yenilenemedi; odadan çıkıp tekrar oluşturun.');
        }
    }
    copyInviteBtn.disabled = false;

    updateRoomStatusFromParticipants(data.participants);
    if (isJoined && (!data.participants || data.participants.length < 2)) {
        renderEmptyRoomCard();
    }
});

socket.on('peer_typing', (data) => {
    if (!isJoined) return;
    typingBar.textContent = data && data.isTyping
        ? `${data.nickname || 'Karşı taraf'} yazıyor...`
        : '';
});

socket.on('receive_message', async (msgObj) => {
    if (!CryptoService.isE2EEReady()) return;
    typingBar.textContent = '';
    try {
        const decryptedText = await CryptoService.decryptMessage(msgObj.payload);
        appendMessage(decryptedText, 'received', msgObj.timestamp, msgObj.nickname || 'Anonymous', msgObj.id);
        notificationManager.onNewMessage(msgObj.nickname || 'Katılımcı');
    } catch (err) {
        console.error('Failed to decrypt incoming message:', err);
        addSystemMessage('Gelen bir mesajın şifresi çözülemedi.');
    }
});

socket.on('messages_deleted', (data) => {
    chatContainer.querySelectorAll('.message-group.received').forEach((el) => el.remove());
    resetGroupTracking();
    addSystemMessage(`${data.nickname || 'Karşı taraf'} kendi mesajlarını sildi.`);
});

socket.on('last_message_deleted', (data) => {
    removeLastBubbleByType('received', data?.deletedId ?? null);
    addSystemMessage(`${data.nickname || 'Karşı taraf'} son mesajını sildi.`);
});

socket.on('delete_all_request', (data) => {
    deleteAllMsg.textContent = `${data.nickname || 'Karşı taraf'} tüm sohbet geçmişini her iki taraftan silmek istiyor. Onaylıyor musunuz?`;
    deleteAllModal.classList.remove('hidden');
});

socket.on('delete_all_cancelled', () => {
    deleteAllModal.classList.add('hidden');
});

socket.on('all_messages_deleted', () => {
    deleteAllModal.classList.add('hidden');
    chatContainer.querySelectorAll('.message-group').forEach((el) => el.remove());
    resetGroupTracking();
    addSystemMessage('Tüm sohbet geçmişi temizlendi.');
});

socket.on('delete_all_rejected', (data) => {
    addSystemMessage(`${data.nickname || 'Karşı taraf'} tüm mesajları silme talebini reddetti.`);
});

// ==========================================================================
// Modal Actions
// ==========================================================================

function rejectPendingDeleteAll() {
    if (deleteAllModal.classList.contains('hidden')) return;
    socket.emit('respond_delete_all', { accepted: false });
    deleteAllModal.classList.add('hidden');
    addSystemMessage('Silme talebini reddettiniz.');
}

deleteAllAccept.addEventListener('click', () => {
    socket.timeout(ACK_TIMEOUT_MS).emit('respond_delete_all', { accepted: true }, (err, res) => {
        if (err || (res && !res.success)) {
            showToast(res?.error || 'İşlem tamamlanamadı.');
        }
    });
    deleteAllModal.classList.add('hidden');
});

deleteAllReject.addEventListener('click', rejectPendingDeleteAll);

shutdownBtn.addEventListener('click', () => {
    shutdownModal.classList.remove('hidden');
});

shutdownCancel.addEventListener('click', () => {
    shutdownModal.classList.add('hidden');
});

shutdownConfirm.addEventListener('click', async () => {
    shutdownModal.classList.add('hidden');
    const tokenForShutdown = activeHostSessionToken || serverInfo.hostToken;
    if (!tokenForShutdown) {
        showToast('Sunucu kapatma yetkisi yalnızca oda sahibinde geçerlidir.');
        return;
    }
    try {
        const res = await fetch('/api/shutdown', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Host-Token': tokenForShutdown,
            },
            body: JSON.stringify({ token: tokenForShutdown }),
        });
        if (!res.ok) {
            const errBody = await res.json().catch(() => null);
            showToast(errBody?.error || 'Sunucu kapatma yetkisi reddedildi.');
            return;
        }
        if (socket.io && socket.io.opts) {
            socket.io.opts.reconnection = false;
        }
        leaveClientSession('Sunucu ve tünel kapatıldı. Sekmeyi güvenle kapatabilirsiniz.', {
            skipRoomFetch: true,
            toastVariant: 'success',
        });
        if (socket.connected) socket.disconnect();
    } catch {
        showToast('Sunucu kapatma isteği gönderilemedi.');
    }
});

// ==========================================================================
// Commands & Message Sending
// ==========================================================================

function executeCommand(cmd) {
    closePopovers();
    if (!isJoined) return;

    if (cmd === '/deletelast') {
        socket.timeout(ACK_TIMEOUT_MS).emit('delete_last_message', (err, response) => {
            if (!err && response && response.success) {
                removeLastBubbleByType('sent', response.deletedId);
                addSystemMessage('Son mesajınız silindi.');
            } else {
                showToast(response?.error || 'Silinecek mesaj bulunamadı.');
            }
        });
        return;
    }

    if (cmd === '/delete') {
        socket.timeout(ACK_TIMEOUT_MS).emit('delete_my_messages', (err, response) => {
            if (!err && response && response.success) {
                chatContainer.querySelectorAll('.message-group.sent').forEach((el) => el.remove());
                resetGroupTracking();
                addSystemMessage(`Kendi mesajlarınız silindi (${response.deleted}).`);
            } else {
                showToast(response?.error || 'Mesajlar silinemedi.');
            }
        });
        return;
    }

    if (cmd === '/deleteall') {
        socket.timeout(ACK_TIMEOUT_MS).emit('request_delete_all', (err, response) => {
            if (!err && response && response.success) {
                if (!response.immediate) {
                    addSystemMessage('Tüm geçmişi silme talebi karşı tarafa gönderildi...');
                }
            } else {
                showToast(response?.error || 'Silme talebi gönderilemedi.');
            }
        });
        return;
    }

    if (cmd === '/quit') {
        socket.emit('quit_room');
        leaveClientSession('Odadan ayrıldınız.');
    }
}

async function sendMessage() {
    if (isSending || !isJoined) return;
    const rawText = messageInput.value.trim();
    if (!rawText) return;

    stopTypingSignal();

    if (rawText === '/delete' || rawText === '/deletelast' || rawText === '/deleteall' || rawText === '/quit') {
        messageInput.value = '';
        autoResizeTextarea();
        messageInput.focus();
        executeCommand(rawText);
        return;
    }

    if (!CryptoService.isE2EEReady()) {
        showToast('Karşı taraf katılmadan canlı ECDH mesajı gönderilemez.');
        return;
    }

    isSending = true;
    sendMessageBtn.disabled = true;

    try {
        const finalText = processEmojiShortcuts(rawText);
        const encryptedPayload = await CryptoService.encryptMessage(finalText);
        const payloadStr = JSON.stringify(encryptedPayload);

        socket.timeout(ACK_TIMEOUT_MS).emit('send_message', payloadStr, (err, response) => {
            isSending = false;
            sendMessageBtn.disabled = !isJoined || !CryptoService.isE2EEReady();

            if (err) {
                showToast('Mesaj zaman aşımına uğradı. Lütfen tekrar deneyin.');
                return;
            }
            if (response && response.success) {
                messageInput.value = '';
                autoResizeTextarea();
                appendMessage(finalText, 'sent', response.timestamp, myNickname, response.id);
                messageInput.focus();
            } else {
                showToast(response?.error || 'Mesaj gönderilemedi.');
            }
        });
    } catch (err) {
        isSending = false;
        sendMessageBtn.disabled = !isJoined || !CryptoService.isE2EEReady();
        console.error('Encryption failed:', err);
        showToast('Mesaj şifrelenemedi.');
    }
}

function stopTypingSignal() {
    clearTimeout(typingTimeout);
    if (isCurrentlyTyping && socket.connected && isJoined) {
        isCurrentlyTyping = false;
        socket.emit('typing', { isTyping: false });
    }
}

// ==========================================================================
// Composer Controls
// ==========================================================================

COMMON_EMOJIS.forEach((emoji) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'emoji-cell';
    btn.textContent = emoji;
    btn.setAttribute('aria-label', emoji);
    btn.addEventListener('click', () => {
        const pos = messageInput.selectionStart ?? messageInput.value.length;
        messageInput.value = messageInput.value.slice(0, pos) + emoji + messageInput.value.slice(pos);
        const nextPos = pos + emoji.length;
        messageInput.selectionStart = nextPos;
        messageInput.selectionEnd = nextPos;
        autoResizeTextarea();
        messageInput.focus();
        closePopovers();
    });
    emojiGrid.appendChild(btn);
});

actionsBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const willOpen = actionsMenu.classList.contains('hidden');
    closePopovers();
    if (willOpen) {
        actionsMenu.classList.remove('hidden');
        actionsBtn.setAttribute('aria-expanded', 'true');
    }
});

actionsMenu.querySelectorAll('[data-action]').forEach((item) => {
    item.addEventListener('click', () => {
        executeCommand(item.dataset.action);
    });
});

emojiBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    const willOpen = emojiPopover.classList.contains('hidden');
    closePopovers();
    if (willOpen) {
        emojiPopover.classList.remove('hidden');
        emojiBtn.setAttribute('aria-expanded', 'true');
    }
});

document.addEventListener('click', (e) => {
    const insidePopover =
        actionsMenu.contains(e.target) || actionsBtn.contains(e.target) ||
        emojiPopover.contains(e.target) || emojiBtn.contains(e.target) ||
        headerThemeMenu.contains(e.target) || themeBtn.contains(e.target) ||
        entryThemeMenu.contains(e.target) || entryThemeBtn.contains(e.target);

    if (!insidePopover) {
        closePopovers();
    }
});

document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        closePopovers();
        shutdownModal.classList.add('hidden');
        if (!deleteAllModal.classList.contains('hidden')) {
            rejectPendingDeleteAll();
        }
    }
});

muteBtn.addEventListener('click', () => {
    notificationManager.audioAlertsEnabled = !notificationManager.audioAlertsEnabled;
    const muted = !notificationManager.audioAlertsEnabled;
    muteBtn.classList.toggle('is-muted', muted);
    muteIconOn.classList.toggle('hidden', muted);
    muteIconOff.classList.toggle('hidden', !muted);
    muteBtn.title = muted ? 'Bildirim sesleri kapalı — açmak için tıklayın' : 'Bildirim sesleri açık — susturmak için tıklayın';
});

messageInput.addEventListener('input', () => {
    autoResizeTextarea();
    if (!isJoined || !socket.connected || !CryptoService.isE2EEReady()) return;
    if (!isCurrentlyTyping) {
        isCurrentlyTyping = true;
        socket.emit('typing', { isTyping: true });
    }
    clearTimeout(typingTimeout);
    typingTimeout = setTimeout(stopTypingSignal, 1800);
});

messageInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendMessage();
    }
});

sendMessageBtn.addEventListener('click', sendMessage);

// ==========================================================================
// Passwordless ECDH Room Create / Invite Join Flow
// ==========================================================================

function ensureSocketConnected() {
    return new Promise((resolve, reject) => {
        if (socket.connected) {
            resolve();
            return;
        }
        const timer = setTimeout(() => {
            socket.off('connect', onConnect);
            socket.off('connect_error', onError);
            reject(new Error('Sunucu bağlantısı zaman aşımına uğradı.'));
        }, ACK_TIMEOUT_MS);

        const onConnect = () => {
            clearTimeout(timer);
            socket.off('connect_error', onError);
            resolve();
        };
        const onError = (err) => {
            clearTimeout(timer);
            socket.off('connect', onConnect);
            reject(err || new Error('Connection failed'));
        };
        socket.once('connect', onConnect);
        socket.once('connect_error', onError);
        socket.connect();
    });
}

function emitWithTimeout(eventName, payload) {
    return new Promise((resolve, reject) => {
        socket.timeout(ACK_TIMEOUT_MS).emit(eventName, payload, (err, response) => {
            if (err) {
                reject(new Error('Sunucu yanıtı zaman aşımına uğradı.'));
                return;
            }
            resolve(response);
        });
    });
}

async function attemptEnterRoom(nickname, isInviteJoin, hostPin, allowSaltRetry = true) {
    const info = await fetchRoomInfo();
    if (!info || !info.roomSalt) {
        throw new Error('Sunucudan oda bilgisi alınamadı.');
    }

    joinBtn.textContent = 'ECDH anahtarı üretiliyor...';
    const publicKey = await CryptoService.initLocalIdentity();

    joinBtn.textContent = 'Bağlanılıyor...';
    await ensureSocketConnected();

    const eventName = isInviteJoin ? 'join_with_invite' : 'create_room';
    const payload = isInviteJoin
        ? { token: pendingInviteToken, nickname, publicKey, roomSalt: info.roomSalt }
        : {
            nickname,
            publicKey,
            roomSalt: info.roomSalt,
            hostPin: hostPin || undefined,
            hostKey: pendingHostKey || undefined,
        };

    const response = await emitWithTimeout(eventName, payload);

    if (response && !response.success && response.code === 'STALE_SALT' && allowSaltRetry) {
        return attemptEnterRoom(nickname, isInviteJoin, hostPin, false);
    }

    return response;
}

loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (isJoining || isJoined) return;

    if (!CryptoService.isAvailable()) {
        showToast('Web Crypto API bu bağlamda kullanılamıyor (localhost veya HTTPS gerekli).');
        return;
    }

    const nickname = nicknameInput.value.trim();
    if (!nickname) {
        showToast('Lütfen bir görünen ad girin.');
        nicknameInput.focus();
        return;
    }

    const isInviteJoin = Boolean(pendingInviteToken);
    const hostPin = hostPinInput.value.trim();
    if (!isInviteJoin && !pendingHostKey && serverInfo.requiresHostAuth && !hostPin) {
        showToast('Lütfen Termux ekranındaki 6 haneli Sahip Kodunu girin.');
        hostPinInput.focus();
        return;
    }

    isJoining = true;
    joinBtn.disabled = true;

    try {
        const response = await attemptEnterRoom(nickname, isInviteJoin, hostPin);

        if (!response || !response.success) {
            CryptoService.clearKey();
            showToast(response?.error || 'Odaya katılınamadı.');
            if (
                response?.code === 'INVITE_USED' ||
                response?.code === 'INVITE_EXPIRED' ||
                response?.code === 'INVITE_INVALID_OR_EXPIRED' ||
                response?.code === 'INVITE_INVALID' ||
                response?.code === 'INVALID_INVITE'
            ) {
                pendingInviteToken = null;
            }
            if (response?.code === 'INVALID_HOST_AUTH') {
                pendingHostKey = null;
            }
            isJoining = false;
            await fetchRoomInfo();
            return;
        }

        let completedSession = null;
        if (response.peer && response.peer.publicKey) {
            try {
                completedSession = await CryptoService.completePeerHandshake(response.peer.publicKey, response.roomSalt);
            } catch (handshakeErr) {
                socket.emit('quit_room');
                throw handshakeErr;
            }
        }

        isJoined = true;
        isJoining = false;
        mySocketId = response.socketId;
        myNickname = response.nickname || nickname;
        activeRoomSalt = response.roomSalt;
        activeHostSessionToken = response.hostSessionToken || null;
        pendingInviteToken = null;
        latestInviteUrl = null;
        hostPinInput.value = '';

        loginOverlay.classList.add('hidden');
        shutdownBtn.classList.toggle('hidden', !(serverInfo.canShutdown || response.canShutdown));
        chatContainer.replaceChildren();
        resetGroupTracking();
        updateTunnelUI();

        if (completedSession) {
            updateRoomStatusFromParticipants(response.participants);
            addSystemMessage(`ECDH (P-256) şifreleme kuruldu — Güvenlik kodu: ${completedSession.fingerprint} (karşı tarafla doğrulayın).`);
            messageInput.focus();
        } else {
            updateRoomStatusFromParticipants(response.participants);
            renderEmptyRoomCard();
        }

        await notificationManager.requestPermissions();
    } catch (err) {
        console.error('Enter room failed:', err);
        CryptoService.clearKey();
        isJoining = false;
        showToast(err.message || 'Odaya bağlanılamadı.');
        await fetchRoomInfo();
    }
});

// ==========================================================================
// Lifecycle & Timers
// ==========================================================================

window.addEventListener('focus', () => {
    notificationManager.clearTabNotification();
    document.querySelectorAll('.message-time[data-ts]').forEach((el) => {
        el.textContent = formatSmartTime(el.dataset.ts);
    });
});

setInterval(() => {
    document.querySelectorAll('.message-time[data-ts]').forEach((el) => {
        el.textContent = formatSmartTime(el.dataset.ts);
    });
}, 30_000);

window.addEventListener('beforeunload', () => {
    CryptoService.clearKey();
    if (socket.connected) {
        socket.disconnect();
    }
});

// Initial load
fetchRoomInfo();
