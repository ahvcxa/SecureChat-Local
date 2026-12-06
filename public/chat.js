/**
 * public/chat.js
 * Client integration for SecureChat Local (Warm Paper & Ink UI + Zero-Knowledge E2EE).
 */

'use strict';

const socket = io({ autoConnect: true, reconnectionAttempts: 5 });

// DOM Elements
const loginOverlay = document.getElementById('loginOverlay');
const loginHeading = document.getElementById('loginHeading');
const loginSubtitle = document.getElementById('loginSubtitle');
const cryptoWarning = document.getElementById('cryptoWarning');
const loginForm = document.getElementById('loginForm');
const nicknameInput = document.getElementById('nicknameInput');
const roomSecretGroup = document.getElementById('roomSecretGroup');
const roomSecretInput = document.getElementById('roomSecretInput');
const generateSecretBtn = document.getElementById('generateSecretBtn');
const toggleSecretBtn = document.getElementById('toggleSecretBtn');
const joinBtn = document.getElementById('joinBtn');

const statusBadge = document.getElementById('statusBadge');
const statusText = document.getElementById('statusText');
const fingerprintChip = document.getElementById('fingerprintChip');
const fingerprintText = document.getElementById('fingerprintText');
const copyInviteBtn = document.getElementById('copyInviteBtn');
const muteBtn = document.getElementById('muteBtn');
const muteIconOn = document.getElementById('muteIconOn');
const muteIconOff = document.getElementById('muteIconOff');
const themeBtn = document.getElementById('themeBtn');
const entryThemeBtn = document.getElementById('entryThemeBtn');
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

// Emoji Data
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

// Session State (strictly RAM-only; zero plaintext persisted to disk)
let isJoined = false;
let isJoining = false;
let isSending = false;
let mySocketId = null;
let myNickname = null;
let activeRoomSecret = null;
let pendingInviteToken = null;
let pendingInviteSecret = null;
let serverInfo = {
    hasRoom: false,
    userCount: 0,
    maxUsers: 2,
    roomSalt: null,
    canShutdown: false,
    shutdownToken: null,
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
                // Ignore blocked permission prompts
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
// Theme Management (persists only visual preference, never chat content)
// ==========================================================================

const THEME_STORAGE_KEY = 'securechat_theme';

function applyTheme(theme) {
    const resolved = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', resolved);
    try {
        localStorage.setItem(THEME_STORAGE_KEY, resolved);
    } catch {
        // Ignore storage errors
    }
}

function initTheme() {
    let saved = null;
    try {
        saved = localStorage.getItem(THEME_STORAGE_KEY);
    } catch {
        saved = null;
    }
    if (saved === 'dark' || saved === 'light') {
        applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
        applyTheme('dark');
    } else {
        applyTheme('light');
    }
}

function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    applyTheme(current === 'dark' ? 'light' : 'dark');
}

themeBtn.addEventListener('click', toggleTheme);
entryThemeBtn.addEventListener('click', toggleTheme);
initTheme();

// ==========================================================================
// Invite URL Parsing (?invite=<token>#k=<base64urlSecret>)
// ==========================================================================

function parseInviteFromLocation() {
    const params = new URLSearchParams(window.location.search);
    const inviteToken = params.get('invite');
    let inviteSecret = null;
    let hasFragmentKey = false;

    if (window.location.hash && window.location.hash.length > 1) {
        const hashParams = new URLSearchParams(window.location.hash.slice(1));
        const encodedKey = hashParams.get('k');
        if (encodedKey) {
            hasFragmentKey = true;
            try {
                inviteSecret = CryptoService.base64UrlToUtf8(encodedKey);
            } catch {
                inviteSecret = null;
            }
        }
    }

    if (inviteToken) {
        pendingInviteToken = inviteToken;
        pendingInviteSecret = inviteSecret;
    }

    // Always scrub invite token and/or #k secret fragment from browser URL bar
    if ((inviteToken || hasFragmentKey) && window.history && window.history.replaceState) {
        window.history.replaceState({}, document.title, window.location.pathname);
    }
}

parseInviteFromLocation();

// ==========================================================================
// UI Helpers
// ==========================================================================

function showToast(message, duration = 3400, variant = 'error') {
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

function updateRoomStatusFromParticipants(participants) {
    const list = Array.isArray(participants) ? participants : [];
    const peer = list.find((p) => p.id !== mySocketId);
    const hasSpace = list.length < serverInfo.maxUsers;

    copyInviteBtn.classList.toggle('hidden', !isJoined || !hasSpace);
    if (peer) {
        updateStatus('ready', `E2EE · ${peer.nickname}`);
        removeEmptyRoomCard();
    } else {
        updateStatus('waiting', 'Karşı taraf bekleniyor (1/2)');
    }
}

function setComposerEnabled(enabled) {
    messageInput.disabled = !enabled;
    sendMessageBtn.disabled = !enabled;
    actionsBtn.disabled = !enabled;
    emojiBtn.disabled = !enabled;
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
}

function refreshEntryMode() {
    const cryptoReady = CryptoService.isAvailable();
    cryptoWarning.classList.toggle('hidden', cryptoReady);

    const hasInviteWithKey = Boolean(pendingInviteToken && pendingInviteSecret);
    const hasInviteWithoutKey = Boolean(pendingInviteToken && !pendingInviteSecret);
    const isFull = serverInfo.userCount >= serverInfo.maxUsers;

    if (hasInviteWithKey) {
        loginHeading.textContent = 'Davetle Güvenli Katılım';
        loginSubtitle.textContent = 'Tek kullanımlık davet anahtarı algılandı. Sadece görünen adınızı girip sohbete katılın.';
        roomSecretGroup.classList.add('hidden');
        roomSecretInput.required = false;
        if (!isJoining) joinBtn.textContent = 'Davetle Katıl';
    } else if (hasInviteWithoutKey) {
        loginHeading.textContent = 'Davetle Katıl';
        loginSubtitle.textContent = 'Davet kodu bulundu ancak parola bağlantıda yok; oda parolasını manuel girin.';
        roomSecretGroup.classList.remove('hidden');
        generateSecretBtn.classList.add('hidden');
        roomSecretInput.required = true;
        if (!isJoining) joinBtn.textContent = 'Davetle Katıl';
    } else if (isFull) {
        loginHeading.textContent = 'Oda Şu An Dolu (2/2)';
        loginSubtitle.textContent = 'İki kullanıcı sohbeti aktif. Katılımcılardan biri ayrıldığında tekrar deneyebilirsiniz.';
        roomSecretGroup.classList.remove('hidden');
        generateSecretBtn.classList.add('hidden');
        roomSecretInput.required = true;
        if (!isJoining) joinBtn.textContent = 'Tekrar Dene';
    } else if (serverInfo.hasRoom) {
        loginHeading.textContent = 'Aktif Odaya Katıl';
        loginSubtitle.textContent = 'Odada 1 kişi bekliyor. Ortak oda parolasını girerek uçtan uca şifreli sohbete bağlanın.';
        roomSecretGroup.classList.remove('hidden');
        generateSecretBtn.classList.add('hidden');
        roomSecretInput.required = true;
        if (!isJoining) joinBtn.textContent = 'Odaya Katıl';
    } else {
        loginHeading.textContent = 'Yeni Şifreli Oda Kur';
        loginSubtitle.textContent = 'İlk katılan olarak oda parolasını siz belirlersiniz. Parola sunucuya asla gönderilmez.';
        roomSecretGroup.classList.remove('hidden');
        generateSecretBtn.classList.remove('hidden');
        roomSecretInput.required = true;
        if (!isJoining) joinBtn.textContent = 'Odayı Başlat';
    }

    joinBtn.disabled = !cryptoReady || isJoining;
    shutdownBtn.classList.toggle('hidden', !serverInfo.canShutdown);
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
    desc.textContent = 'Tek kullanımlık davet bağlantısını paylaşın. Parola URL parçasında (#) taşınır ve sunucuya ulaşmaz.';

    const actions = document.createElement('div');
    actions.className = 'empty-room-actions';

    const inviteAction = document.createElement('button');
    inviteAction.type = 'button';
    inviteAction.className = 'btn-secondary';
    inviteAction.textContent = 'Davet Bağlantısını Kopyala';
    inviteAction.addEventListener('click', createAndCopyInvite);

    actions.appendChild(inviteAction);
    card.append(title, desc, actions);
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
        lockWrap.title = 'AES-256-GCM uçtan uca şifreli';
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
// Invite Link Creation
// ==========================================================================

function createAndCopyInvite() {
    if (!socket.connected || !isJoined || !activeRoomSecret) {
        showToast('Davet linki üretmek için önce bir odada olmalısınız.');
        return;
    }

    socket.timeout(ACK_TIMEOUT_MS).emit('create_invite', (err, response) => {
        if (err || !response || !response.success) {
            showToast(response?.error || 'Davet bağlantısı oluşturulamadı.');
            return;
        }

        const encodedSecret = CryptoService.utf8ToBase64Url(activeRoomSecret);
        const inviteUrl = `${window.location.origin}${window.location.pathname}?invite=${encodeURIComponent(response.token)}#k=${encodeURIComponent(encodedSecret)}`;

        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(inviteUrl).then(() => {
                showToast('Davet bağlantısı kopyalandı (tek kullanımlık, 5 dk geçerli).', 4200, 'success');
            }).catch(() => {
                window.prompt('Davet bağlantısını kopyalayın:', inviteUrl);
            });
        } else {
            window.prompt('Davet bağlantısını kopyalayın:', inviteUrl);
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
    activeRoomSecret = null;
    CryptoService.clearKey();
    notificationManager.clearTabNotification();

    setComposerEnabled(false);
    closePopovers();
    deleteAllModal.classList.add('hidden');
    copyInviteBtn.classList.add('hidden');
    fingerprintChip.classList.add('hidden');
    fingerprintText.textContent = '';
    typingBar.textContent = '';
    roomSecretInput.value = '';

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
// History Decryption
// ==========================================================================

async function loadHistory(serverMessages) {
    if (!Array.isArray(serverMessages) || serverMessages.length === 0) {
        return;
    }

    let decodedCount = 0;
    for (const msg of serverMessages) {
        try {
            const decryptedText = await CryptoService.decryptMessage(msg.payload);
            const isMine = msg.sender_id === mySocketId ||
                (myNickname && String(msg.nickname || '').toLowerCase() === myNickname.toLowerCase());
            const type = isMine ? 'sent' : 'received';
            appendMessage(decryptedText, type, msg.timestamp, msg.nickname || 'Anonymous', msg.id);
            decodedCount++;
        } catch (err) {
            console.warn('Could not decrypt historical message:', err.message);
        }
    }

    if (decodedCount > 0) {
        addSystemMessage(`${decodedCount} şifreli geçmiş mesaj çözüldü.`);
    }
}

// ==========================================================================
// Socket Events
// ==========================================================================

socket.on('connect_error', () => {
    isJoining = false;
    refreshEntryMode();
    showToast('Yerel sunucuya bağlanılamadı. Sunucunun açık olduğundan emin olun.');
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
    if (!info || isJoined) return;
    serverInfo = {
        ...serverInfo,
        hasRoom: Boolean(info.hasRoom),
        userCount: Number(info.userCount || 0),
        maxUsers: Number(info.maxUsers || 2),
        roomSalt: info.roomSalt || serverInfo.roomSalt,
    };
    refreshEntryMode();
});

socket.on('server_shutting_down', () => {
    if (socket.io && socket.io.opts) {
        socket.io.opts.reconnection = false;
    }
    leaveClientSession('Yerel sunucu kapatıldı. Bu pencereyi güvenle kapatabilirsiniz.', {
        skipRoomFetch: true,
        toastVariant: 'success',
    });
});

socket.on('user_joined', (data) => {
    addSystemMessage(`${data.nickname || 'Katılımcı'} odaya katıldı.`);
    updateRoomStatusFromParticipants(data.participants);
});

socket.on('user_left', (data) => {
    typingBar.textContent = '';
    addSystemMessage(`${data.nickname || 'Katılımcı'} odadan ayrıldı.`);
    updateRoomStatusFromParticipants(data.participants);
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
    if (!serverInfo.shutdownToken) {
        showToast('Sunucu kapatma yetkisi yalnızca yerel makinede geçerlidir.');
        return;
    }
    try {
        const res = await fetch('/api/shutdown', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-Shutdown-Token': serverInfo.shutdownToken,
            },
            body: JSON.stringify({ token: serverInfo.shutdownToken }),
        });
        if (!res.ok) {
            const errBody = await res.json().catch(() => null);
            showToast(errBody?.error || 'Sunucu kapatma yetkisi reddedildi.');
            return;
        }
        if (socket.io && socket.io.opts) {
            socket.io.opts.reconnection = false;
        }
        leaveClientSession('Yerel sunucu kapatıldı. Sekmeyi güvenle kapatabilirsiniz.', {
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
        showToast('Şifreleme anahtarı hazır değil.');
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
            sendMessageBtn.disabled = !isJoined;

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
        sendMessageBtn.disabled = !isJoined;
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
// Composer Controls (Actions Menu, Emoji Picker, Mute, Secret Helpers)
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
    if (!actionsMenu.contains(e.target) && !actionsBtn.contains(e.target) &&
        !emojiPopover.contains(e.target) && !emojiBtn.contains(e.target)) {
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

generateSecretBtn.addEventListener('click', () => {
    try {
        roomSecretInput.value = CryptoService.generatePassphrase();
        roomSecretInput.type = 'text';
        roomSecretInput.focus();
        roomSecretInput.select();
    } catch {
        showToast('Rastgele parola üretilemedi.');
    }
});

toggleSecretBtn.addEventListener('click', () => {
    roomSecretInput.type = roomSecretInput.type === 'password' ? 'text' : 'password';
    roomSecretInput.focus();
});

messageInput.addEventListener('input', () => {
    autoResizeTextarea();
    if (!isJoined || !socket.connected) return;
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
// Login / Join Flow (Zero-Knowledge PBKDF2 + HKDF with Stale-Salt Retry)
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

async function attemptJoinWithSalt(nickname, effectiveSecret, isInviteJoin, allowSaltRetry = true) {
    const info = await fetchRoomInfo();
    if (!info || !info.roomSalt) {
        throw new Error('Sunucudan oda bilgisi alınamadı.');
    }

    joinBtn.textContent = 'Anahtar türetiliyor...';
    const sessionMaterial = await CryptoService.deriveSessionMaterial(effectiveSecret, info.roomSalt);

    joinBtn.textContent = 'Bağlanılıyor...';
    await ensureSocketConnected();

    const eventName = isInviteJoin ? 'join_room_with_invite' : 'join_room';
    const payload = isInviteJoin
        ? { token: pendingInviteToken, nickname, authVerifier: sessionMaterial.authVerifier, roomSalt: info.roomSalt }
        : { nickname, authVerifier: sessionMaterial.authVerifier, roomSalt: info.roomSalt };

    const response = await emitWithTimeout(eventName, payload);

    if (response && !response.success && response.code === 'STALE_SALT' && allowSaltRetry) {
        return attemptJoinWithSalt(nickname, effectiveSecret, isInviteJoin, false);
    }

    return { response, sessionMaterial };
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
    const effectiveSecret = (isInviteJoin && pendingInviteSecret)
        ? pendingInviteSecret
        : roomSecretInput.value.trim();

    if (!effectiveSecret) {
        showToast('Lütfen oda parolasını girin.');
        roomSecretInput.focus();
        return;
    }

    isJoining = true;
    joinBtn.disabled = true;

    try {
        const { response, sessionMaterial } = await attemptJoinWithSalt(nickname, effectiveSecret, isInviteJoin);

        if (!response || !response.success) {
            showToast(response?.error || 'Odaya katılınamadı.');
            if (
                response?.code === 'INVITE_USED' ||
                response?.code === 'INVITE_EXPIRED' ||
                response?.code === 'INVITE_INVALID_OR_EXPIRED' ||
                response?.code === 'INVITE_INVALID' ||
                response?.code === 'INVALID_INVITE'
            ) {
                pendingInviteToken = null;
                pendingInviteSecret = null;
            }
            isJoining = false;
            await fetchRoomInfo();
            return;
        }

        CryptoService.activateSession(sessionMaterial);
        activeRoomSecret = effectiveSecret;
        isJoined = true;
        isJoining = false;
        mySocketId = response.socketId;
        myNickname = response.nickname || nickname;
        pendingInviteToken = null;
        pendingInviteSecret = null;
        roomSecretInput.value = '';

        loginOverlay.classList.add('hidden');
        fingerprintText.textContent = CryptoService.getFingerprint();
        fingerprintChip.classList.remove('hidden');
        setComposerEnabled(true);

        chatContainer.replaceChildren();
        resetGroupTracking();
        updateRoomStatusFromParticipants(response.participants);

        if (Array.isArray(response.messages) && response.messages.length > 0) {
            await loadHistory(response.messages);
        } else if ((response.participants || []).length < 2) {
            renderEmptyRoomCard();
        } else {
            addSystemMessage('Uçtan uca şifreli oturum hazır.');
        }

        await notificationManager.requestPermissions();
        messageInput.focus();
    } catch (err) {
        console.error('Join failed:', err);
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
    activeRoomSecret = null;
    if (socket.connected) {
        socket.disconnect();
    }
});

// Initial load
fetchRoomInfo();
