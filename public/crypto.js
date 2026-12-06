/**
 * public/crypto.js
 * Ephemeral Browser-to-Browser ECDH (P-256) + Directional AES-256-GCM E2EE (v5).
 *
 * Security Properties:
 * - Passwordless invites: invite URLs contain zero passwords or key material.
 * - Perfect Forward Secrecy: fresh non-extractable ECDH P-256 keypairs per peer.
 * - Directional HKDF-SHA-256 subkeys (`myPub->peerPub` for encrypt, `peerPub->myPub`
 *   for decrypt) eliminate ciphertext reflection attacks; per-session `seenIvs` set
 *   prevents in-session replay attacks.
 * - 64-bit SAS verification fingerprint (`XXXX · YYYY · ZZZZ · WWWW`, birthday cost
 *   >= 2^32) binds both peers' public keys and the shared secret against MITM.
 */

'use strict';

const CryptoService = (() => {
    const SALT_PREFIX = 'SecureChatLocal_ECDH_v5:';
    const DIR_INFO_PREFIX = 'securechat-ecdh-dir-aesgcm-v5:';
    const SAS_INFO_PREFIX = 'securechat-ecdh-sas64-v5:';
    const AAD_PREFIX = 'SecureChatLocal:v5:';
    const CHUNK_SIZE = 0x2000;
    const MAX_TRACKED_IVS = 10_000;

    let localIdentity = null;      // { keyPair, publicKeyBase64Url }
    let activeSession = null;      // { txKey, rxKey, fingerprint, aadBytes, seenIvs }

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
        if (typeof str !== 'string' || str.length === 0) {
            throw new Error('Invalid base64url input.');
        }
        const padded = str.replace(/-/g, '+').replace(/_/g, '/');
        const padLen = (4 - (padded.length % 4)) % 4;
        return base64ToUint8(padded + '='.repeat(padLen));
    }

    function formatSas64(bytes) {
        const hex = Array.from(bytes.slice(0, 8), (b) => b.toString(16).padStart(2, '0'))
            .join('')
            .toUpperCase();
        return `${hex.slice(0, 4)} · ${hex.slice(4, 8)} · ${hex.slice(8, 12)} · ${hex.slice(12, 16)}`;
    }

    async function createEcdhIdentity() {
        if (!isAvailable()) {
            const err = new Error(
                'Web Crypto API is unavailable in this browser context. Open SecureChat via localhost or HTTPS.'
            );
            err.code = 'CRYPTO_UNAVAILABLE';
            throw err;
        }

        const subtle = getCrypto().subtle;
        const keyPair = await subtle.generateKey(
            { name: 'ECDH', namedCurve: 'P-256' },
            false,
            ['deriveBits']
        );

        const rawPubBuffer = await subtle.exportKey('raw', keyPair.publicKey);
        const rawPubBytes = new Uint8Array(rawPubBuffer);
        if (rawPubBytes.length !== 65 || rawPubBytes[0] !== 0x04) {
            throw new Error('Unexpected ECDH P-256 public key format.');
        }

        return {
            keyPair,
            publicKeyBase64Url: uint8ToBase64Url(rawPubBytes),
        };
    }

    async function deriveSharedSession(identity, peerPublicKeyBase64Url, roomSalt) {
        if (!isAvailable()) {
            const err = new Error('Web Crypto API is unavailable.');
            err.code = 'CRYPTO_UNAVAILABLE';
            throw err;
        }
        if (!identity || !identity.keyPair || !identity.publicKeyBase64Url) {
            throw new Error('Local ECDH identity is not initialized.');
        }
        if (typeof roomSalt !== 'string' || roomSalt.length === 0) {
            throw new Error('Room salt is required for ECDH key derivation.');
        }

        const peerBytes = base64UrlToUint8(peerPublicKeyBase64Url);
        if (peerBytes.length !== 65 || peerBytes[0] !== 0x04) {
            throw new Error('Invalid peer ECDH P-256 public key.');
        }

        const subtle = getCrypto().subtle;
        const encoder = new TextEncoder();

        const peerCryptoKey = await subtle.importKey(
            'raw',
            peerBytes,
            { name: 'ECDH', namedCurve: 'P-256' },
            false,
            []
        );

        const sharedBits = await subtle.deriveBits(
            { name: 'ECDH', public: peerCryptoKey },
            identity.keyPair.privateKey,
            256
        );

        const myPub = identity.publicKeyBase64Url;
        const peerPub = peerPublicKeyBase64Url;
        const transcript = [myPub, peerPub].sort().join(':');
        const saltBytes = encoder.encode(`${SALT_PREFIX}${roomSalt}`);

        const hkdfBaseKey = await subtle.importKey(
            'raw',
            sharedBits,
            'HKDF',
            false,
            ['deriveBits', 'deriveKey']
        );

        const [sasBits, txKey, rxKey, aadDigest] = await Promise.all([
            subtle.deriveBits(
                {
                    name: 'HKDF',
                    hash: 'SHA-256',
                    salt: saltBytes,
                    info: encoder.encode(`${SAS_INFO_PREFIX}${transcript}`),
                },
                hkdfBaseKey,
                64
            ),
            subtle.deriveKey(
                {
                    name: 'HKDF',
                    hash: 'SHA-256',
                    salt: saltBytes,
                    info: encoder.encode(`${DIR_INFO_PREFIX}${myPub}->${peerPub}:${transcript}`),
                },
                hkdfBaseKey,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt']
            ),
            subtle.deriveKey(
                {
                    name: 'HKDF',
                    hash: 'SHA-256',
                    salt: saltBytes,
                    info: encoder.encode(`${DIR_INFO_PREFIX}${peerPub}->${myPub}:${transcript}`),
                },
                hkdfBaseKey,
                { name: 'AES-GCM', length: 256 },
                false,
                ['decrypt']
            ),
            subtle.digest(
                'SHA-256',
                encoder.encode(`${AAD_PREFIX}${roomSalt}:${transcript}`)
            ),
        ]);

        return {
            txKey,
            rxKey,
            fingerprint: formatSas64(new Uint8Array(sasBits)),
            aadBytes: new Uint8Array(aadDigest),
            seenIvs: new Set(),
            roomSalt,
            transcript,
        };
    }

    async function initLocalIdentity() {
        localIdentity = await createEcdhIdentity();
        clearSessionKey();
        return localIdentity.publicKeyBase64Url;
    }

    function getLocalPublicKey() {
        return localIdentity ? localIdentity.publicKeyBase64Url : null;
    }

    async function completePeerHandshake(peerPublicKeyBase64Url, roomSalt) {
        if (!localIdentity) {
            throw new Error('Local ECDH identity is not ready.');
        }
        const session = await deriveSharedSession(localIdentity, peerPublicKeyBase64Url, roomSalt);
        activateSession(session);
        return session;
    }

    function activateSession(session) {
        if (!session || !session.txKey || !session.rxKey || !session.aadBytes) {
            throw new Error('Cannot activate E2EE without complete ECDH session.');
        }
        activeSession = session;
    }

    async function encryptMessage(plainTextData, sessionOverride = null) {
        const session = sessionOverride || activeSession;
        if (!session || !session.txKey) {
            throw new Error('Encryption key is not ready.');
        }

        const c = getCrypto();
        const encoder = new TextEncoder();
        const dataToEncrypt = encoder.encode(String(plainTextData));
        const iv = c.getRandomValues(new Uint8Array(12));

        const encryptedBuffer = await c.subtle.encrypt(
            { name: 'AES-GCM', iv, additionalData: session.aadBytes },
            session.txKey,
            dataToEncrypt
        );

        return {
            v: 2,
            ciphertext: uint8ToBase64(new Uint8Array(encryptedBuffer)),
            iv: uint8ToBase64(iv),
        };
    }

    async function decryptMessage(payloadOrCiphertext, optionalIv = null, sessionOverride = null) {
        const session = sessionOverride || activeSession;
        if (!session || !session.rxKey) {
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

        if (session.seenIvs && session.seenIvs.has(ivBase64)) {
            throw new Error('Replayed message detected (duplicate IV).');
        }

        try {
            const plainBuffer = await getCrypto().subtle.decrypt(
                { name: 'AES-GCM', iv: ivBytes, additionalData: session.aadBytes },
                session.rxKey,
                encryptedBytes
            );
            if (session.seenIvs) {
                if (session.seenIvs.size >= MAX_TRACKED_IVS) {
                    const oldest = session.seenIvs.values().next().value;
                    session.seenIvs.delete(oldest);
                }
                session.seenIvs.add(ivBase64);
            }
            return new TextDecoder().decode(plainBuffer);
        } catch {
            throw new Error('Message decryption failed. Invalid key or corrupted data.');
        }
    }

    function isE2EEReady() {
        return activeSession !== null;
    }

    function getFingerprint() {
        return activeSession ? activeSession.fingerprint : null;
    }

    function clearSessionKey() {
        activeSession = null;
    }

    function clearKey() {
        localIdentity = null;
        activeSession = null;
    }

    return {
        isAvailable,
        createEcdhIdentity,
        deriveSharedSession,
        initLocalIdentity,
        getLocalPublicKey,
        completePeerHandshake,
        activateSession,
        encryptMessage,
        decryptMessage,
        isE2EEReady,
        getFingerprint,
        clearSessionKey,
        clearKey,
    };
})();

if (typeof module !== 'undefined' && module.exports) {
    module.exports = CryptoService;
}
