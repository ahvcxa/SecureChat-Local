'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseTunnelUrlFromChunk, resolveCloudflaredDownloadAsset } = require('../tunnel.js');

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

test('tunnel: maps cloudflared release assets for Windows and Linux', () => {
    assert.equal(resolveCloudflaredDownloadAsset('linux', 'x64').asset, 'cloudflared-linux-amd64');
    assert.equal(resolveCloudflaredDownloadAsset('linux', 'arm64').asset, 'cloudflared-linux-arm64');
    assert.equal(resolveCloudflaredDownloadAsset('win32', 'x64').asset, 'cloudflared-windows-amd64.exe');
    assert.equal(resolveCloudflaredDownloadAsset('android', 'arm64'), null);
});
