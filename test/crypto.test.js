'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const CryptoService = require('../public/crypto.js');

test('crypto: two independent peers derive identical keys, verifiers, and server-blind SAS fingerprints', async () => {
    const salt = 'room-salt-shared-123456';
    const password = 'correct-horse-battery-staple';

    const peerA = await CryptoService.deriveSessionMaterial(password, salt, { iterations: 10_000 });
    const peerB = await CryptoService.deriveSessionMaterial(password, salt, { iterations: 10_000 });

    assert.equal(peerA.authVerifier, peerB.authVerifier);
    assert.equal(peerA.fingerprint, peerB.fingerprint);
    assert.match(peerA.fingerprint, /^[0-9A-F]{4} · [0-9A-F]{4}$/);
    assert.notEqual(peerA.authVerifier, password);

    // Verify SAS is NOT trivially computable from public (salt, authVerifier) alone
    const naiveHash = crypto.createHash('sha256').update(`sas:${salt}:${peerA.authVerifier}`).digest('hex').slice(0, 8).toUpperCase();
    assert.notEqual(peerA.fingerprint, `${naiveHash.slice(0, 4)} · ${naiveHash.slice(4, 8)}`);

    const encrypted = await CryptoService.encryptMessage('Merhaba güvenli sohbet 🔐', peerA);
    assert.equal(encrypted.v, 1);

    const plainFromObj = await CryptoService.decryptMessage(encrypted, null, peerB);
    const plainFromJson = await CryptoService.decryptMessage(JSON.stringify(encrypted), null, peerB);
    const plainFromLegacy = await CryptoService.decryptMessage(encrypted.ciphertext, encrypted.iv, peerB);

    assert.equal(plainFromObj, 'Merhaba güvenli sohbet 🔐');
    assert.equal(plainFromJson, 'Merhaba güvenli sohbet 🔐');
    assert.equal(plainFromLegacy, 'Merhaba güvenli sohbet 🔐');
});

test('crypto: wrong password, mismatched roomSalt AAD, or invalid IV length fails decryption', async () => {
    const peerA = await CryptoService.deriveSessionMaterial('secret-one', 'salt-1', { iterations: 10_000 });
    const wrongPass = await CryptoService.deriveSessionMaterial('secret-two', 'salt-1', { iterations: 10_000 });
    const wrongSalt = await CryptoService.deriveSessionMaterial('secret-one', 'salt-2', { iterations: 10_000 });

    assert.notEqual(peerA.authVerifier, wrongPass.authVerifier);
    assert.notEqual(peerA.authVerifier, wrongSalt.authVerifier);
    assert.notEqual(peerA.fingerprint, wrongPass.fingerprint);

    const encrypted = await CryptoService.encryptMessage('Top secret', peerA);
    await assert.rejects(() => CryptoService.decryptMessage(encrypted, null, wrongPass));
    await assert.rejects(() => CryptoService.decryptMessage(encrypted, null, wrongSalt));

    // AAD mismatch with same key must also reject
    await assert.rejects(() =>
        CryptoService.decryptMessage(encrypted, null, { aesKey: peerA.aesKey, roomSalt: 'tampered-salt' })
    );

    // Invalid IV length (not 12 bytes) must reject
    await assert.rejects(
        () => CryptoService.decryptMessage({ ciphertext: encrypted.ciphertext, iv: Buffer.from('short').toString('base64') }, null, peerA),
        /12 bytes/
    );
});

test('crypto: handles large payloads (>90KB) without String.fromCharCode stack overflow', async () => {
    const session = await CryptoService.deriveSessionMaterial('large-payload-key', 'salt-large', { iterations: 10_000 });
    const hugeText = 'A'.repeat(95_000) + '🌟';

    const encrypted = await CryptoService.encryptMessage(hugeText, session);
    const decrypted = await CryptoService.decryptMessage(encrypted, null, session);
    assert.equal(decrypted, hugeText);
});

test('crypto: passphrase generator respects custom lengths, base64url round-trip, and clearKey hygiene', async () => {
    const pass12 = CryptoService.generatePassphrase();
    assert.match(pass12, /^[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$/);

    const pass16 = CryptoService.generatePassphrase(16);
    assert.match(pass16, /^[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$/);

    const original = 'parola-ğüşiöç-🔑-2026';
    const encoded = CryptoService.utf8ToBase64Url(original);
    assert.equal(CryptoService.base64UrlToUtf8(encoded), original);

    const mat = await CryptoService.deriveSessionMaterial('temp-secret', 'salt-clear', { iterations: 10_000 });
    CryptoService.activateSession(mat);
    assert.equal(CryptoService.isE2EEReady(), true);
    assert.ok(CryptoService.getFingerprint());

    CryptoService.clearKey();
    assert.equal(CryptoService.isE2EEReady(), false);
    assert.equal(CryptoService.getFingerprint(), null);
});
