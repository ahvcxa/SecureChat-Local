#!/usr/bin/env node
/**
 * scripts/launch.js
 * Cross-platform (Windows, Linux, Android Termux) zero-Docker launcher for SecureChat Local.
 *
 * - Picks an available port automatically if the preferred port is busy (leaking zero timers).
 * - Optionally opens an ephemeral HTTPS tunnel (`--tunnel`, or toggled from UI) so friends
 *   on phones or remote networks can connect immediately with zero port forwarding.
 * - Automatically shuts down both the server and any active tunnel when the last window closes.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { createAppServer, getLanIPv4, formatHttpHost } = require('../server.js');

function readPortArg(argv, envPort) {
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        let raw = null;
        if (arg === '--port' && argv[i + 1] !== undefined) {
            raw = argv[i + 1];
        } else if (arg.startsWith('--port=')) {
            raw = arg.slice('--port='.length);
        }
        if (raw !== null) {
            const parsed = Number(raw);
            if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 65535) {
                return parsed;
            }
        }
    }
    const envParsed = Number(envPort);
    if (envPort !== undefined && envPort !== '' && Number.isInteger(envParsed) && envParsed >= 0 && envParsed <= 65535) {
        return envParsed;
    }
    return 3000;
}

function findExecutableInPath(binaryName) {
    const pathEnv = process.env.PATH || '';
    const dirs = pathEnv.split(path.delimiter).filter(Boolean);
    const candidates = process.platform === 'win32' && !binaryName.endsWith('.exe')
        ? [`${binaryName}.exe`, binaryName]
        : [binaryName];

    for (const dir of dirs) {
        for (const name of candidates) {
            const candidate = path.join(dir, name);
            try {
                if (!fs.statSync(candidate).isFile()) continue;
                fs.accessSync(candidate, process.platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
                return candidate;
            } catch {
                // Continue searching PATH
            }
        }
    }
    return null;
}

function spawnDetachedSafe(cmd, args, url, extraOptions = {}) {
    try {
        const child = spawn(cmd, args, {
            detached: true,
            stdio: 'ignore',
            ...extraOptions,
        });
        child.on('error', () => {
            console.log(`Tarayıcı otomatik açılamadı. Şu adresi manuel açın: ${url}`);
        });
        child.unref();
        return true;
    } catch {
        console.log(`Tarayıcı otomatik açılamadı. Şu adresi manuel açın: ${url}`);
        return false;
    }
}

function openBrowser(url) {
    if (process.platform === 'win32') {
        spawnDetachedSafe('cmd', ['/c', 'start', '', url], url, { windowsHide: true });
        return;
    }

    if (process.platform === 'darwin') {
        spawnDetachedSafe('open', [url], url);
        return;
    }

    const chromiumCandidates = [
        'chromium',
        'chromium-browser',
        'google-chrome',
        'google-chrome-stable',
        'brave',
        'brave-browser',
        'microsoft-edge',
    ];
    for (const bin of chromiumCandidates) {
        const resolved = findExecutableInPath(bin);
        if (resolved) {
            spawnDetachedSafe(resolved, [`--app=${url}`], url);
            return;
        }
    }

    const xdgOpen = findExecutableInPath('xdg-open');
    if (xdgOpen) {
        spawnDetachedSafe(xdgOpen, [url], url);
        return;
    }

    console.log(`Tarayıcı bulunamadı. Şu adresi manuel açın: ${url}`);
}

async function startWithPortFallback(host, startPort, autoShutdown, onShutdown, maxAttempts = 10, extraOptions = {}) {
    let lastError = null;
    for (let offset = 0; offset < maxAttempts; offset++) {
        const candidatePort = startPort === 0 ? 0 : startPort + offset;
        if (candidatePort > 65535) break;

        const appInstance = createAppServer({
            host,
            port: candidatePort,
            autoShutdown,
            onShutdown,
            ...extraOptions,
        });

        try {
            const info = await appInstance.start();
            return { appInstance, ...info };
        } catch (err) {
            await appInstance.shutdown('port-bind-failed');
            if (err && err.code === 'EADDRINUSE' && startPort !== 0) {
                lastError = err;
                continue;
            }
            throw err;
        }
    }
    throw lastError || new Error('No free port available.');
}

if (require.main === module) {
    const argv = process.argv.slice(2);
    const flags = new Set(argv);
    const lanMode = flags.has('--lan') || process.env.HOST === '0.0.0.0';
    const host = lanMode ? '0.0.0.0' : (process.env.HOST || '127.0.0.1');
    const preferredPort = readPortArg(argv, process.env.PORT);
    const shouldOpenBrowser = !flags.has('--no-open');
    const autoShutdown = !flags.has('--no-auto-shutdown');
    const startTunnelOnBoot = flags.has('--tunnel') || process.env.AUTO_TUNNEL === '1';

    startWithPortFallback(host, preferredPort, autoShutdown, () => process.exit(0))
        .then(async ({ appInstance, port }) => {
            // Register signal handlers BEFORE tunnel startup so Ctrl+C cancels download/tunnel cleanly
            const handleSignal = (sig) => {
                console.log(`\n${sig} alındı, bellek ve tünel temizlenip kapatılıyor...`);
                appInstance.shutdown(sig);
            };
            process.on('SIGINT', () => handleSignal('SIGINT'));
            process.on('SIGTERM', () => handleSignal('SIGTERM'));
            process.on('SIGHUP', () => handleSignal('SIGHUP'));

            const url = `http://${formatHttpHost(host)}:${port}`;
            let publicUrl = appInstance.getState().publicUrl;

            if (startTunnelOnBoot && !publicUrl) {
                try {
                    const tunnelInfo = await appInstance.startTunnel();
                    publicUrl = tunnelInfo.url;
                } catch (err) {
                    console.error(`[tünel] Uzak HTTPS tüneli açılamadı (yerel mod devam ediyor): ${err.message}`);
                }
            }

            const state = appInstance.getState();
            console.log('');
            console.log('  SecureChat Local');
            console.log(`  Yerel Adres    : ${url}`);
            if (publicUrl) {
                console.log(`  Uzak HTTPS     : ${publicUrl}`);
                console.log(`  Sahip Kodu     : ${state.hostPin}  (Başka telefondan tarayıcıyla oda açmak için)`);
                console.log(`  Tek-Tık Sahip  : ${publicUrl}/?host=${state.hostAccessKey}`);
                console.log('  Arkadaş Daveti : Odayı açtıktan sonra içerideki "Davet Bağlantısını Kopyala" linkini gönderin.');
            }
            if (host === '0.0.0.0') {
                const lanIp = getLanIPv4();
                if (lanIp) {
                    console.log(`  LAN Adresi     : http://${lanIp}:${port}`);
                }
            }
            console.log(`  Otomatik Kapan : ${autoShutdown ? 'Aktif (son pencere kapanınca sunucu + tünel biter)' : 'Kapalı'}`);
            console.log('  Docker / Disk  : Kullanılmıyor (yalnızca geçici RAM)');
            console.log('  Çıkmak için    : Pencereyi kapatın veya Ctrl+C basın');
            console.log('');

            if (shouldOpenBrowser) {
                openBrowser(url);
            }
        })
        .catch((err) => {
            console.error('SecureChat Local başlatılamadı:', err.message);
            process.exit(1);
        });
}

module.exports = {
    readPortArg,
    findExecutableInPath,
    startWithPortFallback,
};
