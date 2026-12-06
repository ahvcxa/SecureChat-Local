'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const CryptoService = require('../public/crypto.js');

test('crypto (ECDH P-256): two independent peers derive directional AES-256-GCM keys and identical 64-bit SAS', async () => {
    const roomSalt = 'room-salt-ecdh-test-001';
    const idA = await CryptoService.createEcdhIdentity();
    const idB = await CryptoService.createEcdhIdentity();

    assert.notEqual(idA.publicKeyBase64Url, idB.publicKeyBase64Url);

    const sessionA = await CryptoService.deriveSharedSession(idA, idB.publicKeyBase64Url, roomSalt);
    const sessionB = await CryptoService.deriveSharedSession(idB, idA.publicKeyBase64Url, roomSalt);

    assert.equal(sessionA.fingerprint, sessionB.fingerprint);
    assert.match(sessionA.fingerprint, /^[0-9A-F]{4} · [0-9A-F]{4} · [0-9A-F]{4} · [0-9A-F]{4}$/);
    assert.equal(sessionA.transcript, sessionB.transcript);

    const enc1 = await CryptoService.encryptMessage('Parolasız ECDH canlı mesaj 🔐', sessionA);
    const enc2 = await CryptoService.encryptMessage('JSON payload test', sessionA);
    const enc3 = await CryptoService.encryptMessage('Legacy 2-arg test', sessionA);
    assert.equal(enc1.v, 2);

    assert.equal(await CryptoService.decryptMessage(enc1, null, sessionB), 'Parolasız ECDH canlı mesaj 🔐');
    assert.equal(await CryptoService.decryptMessage(JSON.stringify(enc2), null, sessionB), 'JSON payload test');
    assert.equal(await CryptoService.decryptMessage(enc3.ciphertext, enc3.iv, sessionB), 'Legacy 2-arg test');

    // Reflection attack: Alice's ciphertext reflected back to Alice MUST fail (directional rxKey != txKey)
    await assert.rejects(() => CryptoService.decryptMessage(enc1, null, sessionA));

    // Replay attack: replaying an already-decrypted IV MUST fail
    await assert.rejects(() => CryptoService.decryptMessage(enc1, null, sessionB), /Replayed message/);
});

test('crypto (ECDH P-256): MITM substitution produces mismatched 64-bit SAS fingerprints and breaks decryption', async () => {
    const roomSalt = 'room-salt-mitm-check';
    const idA = await CryptoService.createEcdhIdentity();
    const idB = await CryptoService.createEcdhIdentity();
    const idMitm = await CryptoService.createEcdhIdentity();

    const sessionAWithMitm = await CryptoService.deriveSharedSession(idA, idMitm.publicKeyBase64Url, roomSalt);
    const sessionBWithMitm = await CryptoService.deriveSharedSession(idB, idMitm.publicKeyBase64Url, roomSalt);

    assert.notEqual(sessionAWithMitm.fingerprint, sessionBWithMitm.fingerprint);

    const encrypted = await CryptoService.encryptMessage('Sensitive message', sessionAWithMitm);
    await assert.rejects(() => CryptoService.decryptMessage(encrypted, null, sessionBWithMitm));

    const honestA = await CryptoService.deriveSharedSession(idA, idB.publicKeyBase64Url, roomSalt);
    const tamperedSaltB = await CryptoService.deriveSharedSession(idB, idA.publicKeyBase64Url, 'other-salt');
    const honestEnc = await CryptoService.encryptMessage('Bound to salt', honestA);
    await assert.rejects(() => CryptoService.decryptMessage(honestEnc, null, tamperedSaltB));
});

test('crypto (ECDH P-256): rejects malformed peer public keys and invalid IV lengths', async () => {
    const idA = await CryptoService.createEcdhIdentity();
    await assert.rejects(() => CryptoService.deriveSharedSession(idA, 'not-a-valid-key', 'salt-1'));

    const idB = await CryptoService.createEcdhIdentity();
    const sessionA = await CryptoService.deriveSharedSession(idA, idB.publicKeyBase64Url, 'salt-1');
    const sessionB = await CryptoService.deriveSharedSession(idB, idA.publicKeyBase64Url, 'salt-1');
    const enc = await CryptoService.encryptMessage('check iv', sessionA);

    await assert.rejects(
        () => CryptoService.decryptMessage({ ciphertext: enc.ciphertext, iv: Buffer.from('short').toString('base64') }, null, sessionB),
        /12 bytes/
    );
});

test('crypto (ECDH P-256): handles >90KB payloads without stack overflow and clears state cleanly', async () => {
    const pubA = await CryptoService.initLocalIdentity();
    const idB = await CryptoService.createEcdhIdentity();
    const sessionA = await CryptoService.completePeerHandshake(idB.publicKeyBase64Url, 'salt-large');
    const sessionB = await CryptoService.deriveSharedSession(idB, pubA, 'salt-large');

    assert.equal(CryptoService.isE2EEReady(), true);
    assert.equal(CryptoService.getFingerprint(), sessionB.fingerprint);
    assert.equal(sessionA.fingerprint, sessionB.fingerprint);

    const hugeText = 'U'.repeat(95_000) + '☢️';
    const encrypted = await CryptoService.encryptMessage(hugeText);
    const decrypted = await CryptoService.decryptMessage(encrypted, null, sessionB);
    assert.equal(decrypted, hugeText);

    CryptoService.clearKey();
    assert.equal(CryptoService.isE2EEReady(), false);
    assert.equal(CryptoService.getFingerprint(), null);
    assert.equal(CryptoService.getLocalPublicKey(), null);
});
