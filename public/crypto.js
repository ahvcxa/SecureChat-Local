/**
 * public/crypto.js
 * Zero-Knowledge End-to-End Encryption (E2EE) using Web Crypto API.
 *
 * Protocol (v4):
 * 1. Client fetches per-room random `roomSalt` from server.
 * 2. PBKDF2-SHA-256 (210,000 iterations) stretches (roomPassword, roomSalt) into
 *    a 256-bit master secret.
 * 3. HKDF-SHA-256 derives three domain-separated outputs from master secret:
 *    - `authVerifier` (base64url): sent to server for constant-time room auth.
 *      The server hashes it again and never sees the plaintext password.
 *    - `encryptionKey` (non-extractable AES-256-GCM key): stays strictly in
 *      browser memory; both users with the same password derive identical keys.
 *    - `fingerprint` (4-byte SAS code `XXXX · YYYY`): derived directly from the
 *      master secret so the server/MITM cannot forge or compute it.
 * 4. Every AES-GCM ciphertext binds `roomSalt` as Additional Authenticated Data (AAD),
 *    preventing cross-session ciphertext replay.
 */

'use strict';

const CryptoService = (() => {
    const PBKDF2_ITERATIONS = 210_000;
    const SALT_PREFIX = 'SecureChatLocal_v4:';
    const AUTH_INFO = 'securechat-auth-verifier-v4';
    const E2EE_INFO = 'securechat-e2ee-aesgcm-v4';
    const SAS_INFO = 'securechat-sas-fingerprint-v4';
    const AAD_PREFIX = 'SecureChatLocal:v4:';
    const CHUNK_SIZE = 0x2000;
    const PASS_ALPHABET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';

    let derivedKey = null;
    let currentFingerprint = null;
    let currentAadBytes = null;

    function getCrypto() {
        return globalThis.crypto || null;
    }

    function isAvailable() {
        const c = getCrypto();
        return Boolean(c && c.subtle && typeof c.getRandomValues === 'function');
    }

    function uint8ToBase64(bytes) {
        let binary = '';
        for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
            const slice = bytes.subarray(i, i + CHUNK_SIZE);
            binary += String.fromCharCode(...slice);
        }
        if (typeof btoa === 'function') {
            return btoa(binary);
        }
        return Buffer.from(bytes).toString('base64');
    }

    function base64ToUint8(base64) {
        if (typeof base64 !== 'string' || base64.length === 0) {
            throw new Error('Invalid base64 input.');
        }
        if (typeof atob === 'function') {
            const binary = atob(base64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes;
        }
        return new Uint8Array(Buffer.from(base64, 'base64'));
    }

    function uint8ToBase64Url(bytes) {
        return uint8ToBase64(bytes)
            .replace(/\+/g, '-')
            .replace(/\//g, '_')
            .replace(/=+$/g, '');
    }

    function base64UrlToUint8(str) {
        const padded = str.replace(/-/g, '+').replace(/_/g, '/');
        const padLen = (4 - (padded.length % 4)) % 4;
        return base64ToUint8(padded + '='.repeat(padLen));
    }

    function utf8ToBase64Url(text) {
        const encoder = new TextEncoder();
        return uint8ToBase64Url(encoder.encode(String(text)));
    }

    function base64UrlToUtf8(encoded) {
        const decoder = new TextDecoder();
        return decoder.decode(base64UrlToUint8(encoded));
    }

    function encodeAad(roomSalt) {
        if (!roomSalt) return null;
        return new TextEncoder().encode(`${AAD_PREFIX}${roomSalt}`);
    }

    /**
     * Generates a uniform unbiased passphrase using rejection sampling.
     */
    function generatePassphrase(charLength = 12) {
        const c = getCrypto();
        if (!c || typeof c.getRandomValues !== 'function') {
            throw new Error('Secure random generator unavailable.');
        }
        const targetLen = Number.isInteger(charLength) && charLength >= 4 ? charLength : 12;
        const limit = Math.floor(256 / PASS_ALPHABET.length) * PASS_ALPHABET.length;
        const chars = [];
        const batch = new Uint8Array(Math.max(32, targetLen * 2));

        while (chars.length < targetLen) {
            c.getRandomValues(batch);
            for (let i = 0; i < batch.length && chars.length < targetLen; i++) {
                if (batch[i] < limit) {
                    chars.push(PASS_ALPHABET[batch[i] % PASS_ALPHABET.length]);
                }
            }
        }

        const groups = [];
        for (let i = 0; i < chars.length; i += 4) {
            groups.push(chars.slice(i, i + 4).join(''));
        }
        return groups.join('-');
    }

    async function deriveSessionMaterial(password, roomSalt, options = {}) {
        if (!isAvailable()) {
            const err = new Error(
                'Web Crypto API is unavailable in this browser context. Open SecureChat via localhost or HTTPS.'
            );
            err.code = 'CRYPTO_UNAVAILABLE';
            throw err;
        }
        if (typeof password !== 'string' || password.length === 0) {
            throw new Error('Room password cannot be empty.');
        }
        if (typeof roomSalt !== 'string' || roomSalt.length === 0) {
            throw new Error('Room salt is required for key derivation.');
        }

        const subtle = getCrypto().subtle;
        const encoder = new TextEncoder();
        const iterations = Number.isInteger(options.iterations) && options.iterations >= 1000
            ? options.iterations
            : PBKDF2_ITERATIONS;

        const passwordKey = await subtle.importKey(
            'raw',
            encoder.encode(password),
            'PBKDF2',
            false,
            ['deriveBits']
        );

        const masterBits = await subtle.deriveBits(
            {
                name: 'PBKDF2',
                salt: encoder.encode(`${SALT_PREFIX}${roomSalt}`),
                iterations,
                hash: 'SHA-256',
            },
            passwordKey,
            256
        );

        const hkdfBaseKey = await subtle.importKey(
            'raw',
            masterBits,
            'HKDF',
            false,
            ['deriveBits', 'deriveKey']
        );

        const [authBits, sasBits, aesKey] = await Promise.all([
            subtle.deriveBits(
                {
                    name: 'HKDF',
                    hash: 'SHA-256',
                    salt: new Uint8Array(0),
                    info: encoder.encode(AUTH_INFO),
                },
                hkdfBaseKey,
                256
            ),
            subtle.deriveBits(
                {
                    name: 'HKDF',
                    hash: 'SHA-256',
                    salt: new Uint8Array(0),
                    info: encoder.encode(SAS_INFO),
                },
                hkdfBaseKey,
                32
            ),
            subtle.deriveKey(
                {
                    name: 'HKDF',
                    hash: 'SHA-256',
                    salt: new Uint8Array(0),
                    info: encoder.encode(E2EE_INFO),
                },
                hkdfBaseKey,
                {
                    name: 'AES-GCM',
                    length: 256,
                },
                false,
                ['encrypt', 'decrypt']
            ),
        ]);

        const authVerifier = uint8ToBase64Url(new Uint8Array(authBits));
        const sasHex = Array.from(new Uint8Array(sasBits), (b) => b.toString(16).padStart(2, '0'))
            .join('')
            .toUpperCase();
        const fingerprint = `${sasHex.slice(0, 4)} · ${sasHex.slice(4, 8)}`;

        return {
            authVerifier,
            fingerprint,
            roomSalt,
            aesKey,
        };
    }

    function activateSession(material) {
        if (!material || !material.aesKey || !material.roomSalt) {
            throw new Error('Cannot activate E2EE without complete session material.');
        }
        derivedKey = material.aesKey;
        currentFingerprint = material.fingerprint || null;
        currentAadBytes = encodeAad(material.roomSalt);
    }

    async function encryptMessage(plainTextData, sessionOverride = null) {
        const activeKey = sessionOverride ? (sessionOverride.aesKey || sessionOverride) : derivedKey;
        const aadBytes = sessionOverride && sessionOverride.roomSalt
            ? encodeAad(sessionOverride.roomSalt)
            : currentAadBytes;

        if (!activeKey) {
            throw new Error('Encryption key is not ready.');
        }

        const c = getCrypto();
        const encoder = new TextEncoder();
        const dataToEncrypt = encoder.encode(String(plainTextData));
        const iv = c.getRandomValues(new Uint8Array(12));

        const params = aadBytes
            ? { name: 'AES-GCM', iv, additionalData: aadBytes }
            : { name: 'AES-GCM', iv };

        const encryptedBuffer = await c.subtle.encrypt(params, activeKey, dataToEncrypt);

        return {
            v: 1,
            ciphertext: uint8ToBase64(new Uint8Array(encryptedBuffer)),
            iv: uint8ToBase64(iv),
        };
    }

    async function decryptMessage(payloadOrCiphertext, optionalIv = null, sessionOverride = null) {
        const activeKey = sessionOverride ? (sessionOverride.aesKey || sessionOverride) : derivedKey;
        const aadBytes = sessionOverride && sessionOverride.roomSalt
            ? encodeAad(sessionOverride.roomSalt)
            : currentAadBytes;

        if (!activeKey) {
            throw new Error('Decryption key is not ready.');
        }

        let ciphertextBase64;
        let ivBase64;

        if (typeof payloadOrCiphertext === 'string' && optionalIv !== null) {
            ciphertextBase64 = payloadOrCiphertext;
            ivBase64 = optionalIv;
        } else {
            let parsed = payloadOrCiphertext;
            if (typeof parsed === 'string') {
                parsed = JSON.parse(parsed);
            }
            if (!parsed || typeof parsed !== 'object') {
                throw new Error('Invalid encrypted payload.');
            }
            ciphertextBase64 = parsed.ciphertext;
            ivBase64 = parsed.iv;
        }

        if (!ciphertextBase64 || !ivBase64) {
            throw new Error('Encrypted payload missing ciphertext or IV.');
        }

        const encryptedBytes = base64ToUint8(ciphertextBase64);
        const ivBytes = base64ToUint8(ivBase64);
        if (ivBytes.length !== 12) {
            throw new Error('Invalid AES-GCM IV length (must be 12 bytes).');
        }

        const params = aadBytes
            ? { name: 'AES-GCM', iv: ivBytes, additionalData: aadBytes }
            : { name: 'AES-GCM', iv: ivBytes };

        try {
            const plainBuffer = await getCrypto().subtle.decrypt(params, activeKey, encryptedBytes);
            return new TextDecoder().decode(plainBuffer);
        } catch {
            throw new Error('Message decryption failed. Invalid key or corrupted data.');
        }
    }

    function isE2EEReady() {
        return derivedKey !== null;
    }

    function getFingerprint() {
        return currentFingerprint;
    }

    function clearKey() {
        derivedKey = null;
        currentFingerprint = null;
        currentAadBytes = null;
    }

    return {
        isAvailable,
        deriveSessionMaterial,
        activateSession,
        encryptMessage,
        decryptMessage,
        isE2EEReady,
        getFingerprint,
        clearKey,
        generatePassphrase,
        utf8ToBase64Url,
        base64UrlToUtf8,
    };
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = CryptoService;
}
