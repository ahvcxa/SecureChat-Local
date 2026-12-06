'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseTunnelUrlFromChunk, resolveCloudflaredDownloadAsset } = require('../tunnel.js');
const { parseAdbDevices } = require('../scripts/phone-bridge.js');

test('tunnel: parses Cloudflare Quick Tunnel and localhost.run HTTPS URLs safely', () => {
    const cfLog = '2026-12-06 INF |  https://warm-paper-secure-chat.trycloudflare.com  |\n';
    const cfParsed = parseTunnelUrlFromChunk(cfLog, 'cloudflared');
    assert.deepEqual(cfParsed, {
        url: 'https://warm-paper-secure-chat.trycloudflare.com',
        host: 'warm-paper-secure-chat.trycloudflare.com',
    });

    const sshBannerAndUrl = [
        'Manage your tunnels at https://admin.localhost.run',
        'Docs: https://docs.localhost.run',
        'tunneled with tls termination, https://abc123def456.lhr.life',
    ].join('\n');
    const sshParsed = parseTunnelUrlFromChunk(sshBannerAndUrl, 'ssh');
    assert.deepEqual(sshParsed, {
        url: 'https://abc123def456.lhr.life',
        host: 'abc123def456.lhr.life',
    });

    assert.equal(parseTunnelUrlFromChunk('https://admin.localhost.run', 'ssh'), null);
    assert.equal(parseTunnelUrlFromChunk('http://insecure.trycloudflare.com', 'auto'), null);
    assert.equal(parseTunnelUrlFromChunk('no url here', 'auto'), null);
});

test('tunnel: maps cloudflared release assets for Windows and Linux and skips Bionic Android', () => {
    assert.equal(resolveCloudflaredDownloadAsset('linux', 'x64').asset, 'cloudflared-linux-amd64');
    assert.equal(resolveCloudflaredDownloadAsset('linux', 'arm64').asset, 'cloudflared-linux-arm64');
    assert.equal(resolveCloudflaredDownloadAsset('win32', 'x64').asset, 'cloudflared-windows-amd64.exe');
    assert.equal(resolveCloudflaredDownloadAsset('android', 'arm64'), null);
});

test('phone-bridge: parses adb devices output cleanly', () => {
    const sample = [
        'List of devices attached',
        'RF8N93JAF9Z\tunauthorized',
        'emulator-5554\tdevice',
        '',
    ].join('\n');

    assert.deepEqual(parseAdbDevices(sample), [
        { serial: 'RF8N93JAF9Z', state: 'unauthorized' },
        { serial: 'emulator-5554', state: 'device' },
    ]);
});
