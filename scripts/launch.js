#!/usr/bin/env node
/**
 * scripts/launch.js
 * Cross-platform (Windows & Linux) zero-Docker launcher for SecureChat Local.
 *
 * - Picks an available port automatically if the preferred port is busy (leaking zero timers).
 * - Opens the app in the user's browser (handling missing browser binaries safely).
 * - Automatically shuts down cleanly when the last browser window/tab closes.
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
    for (const dir of dirs) {
        const candidate = path.join(dir, binaryName);
        try {
            fs.accessSync(candidate, fs.constants.X_OK);
            return candidate;
        } catch {
            // Continue searching PATH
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

async function startWithPortFallback(host, startPort, autoShutdown, onShutdown, maxAttempts = 10) {
    let lastError = null;
    for (let offset = 0; offset < maxAttempts; offset++) {
        const candidatePort = startPort === 0 ? 0 : startPort + offset;
        if (candidatePort > 65535) break;

        const appInstance = createAppServer({
            host,
            port: candidatePort,
            autoShutdown,
            onShutdown,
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

    startWithPortFallback(host, preferredPort, autoShutdown, () => process.exit(0))
        .then(({ appInstance, port }) => {
            const url = `http://${formatHttpHost(host)}:${port}`;

            console.log('');
            console.log('  SecureChat Local');
            console.log(`  Adres          : ${url}`);
            if (host === '0.0.0.0') {
                const lanIp = getLanIPv4();
                if (lanIp) {
                    console.log(`  LAN Adresi     : http://${lanIp}:${port} (Web Crypto için HTTPS proxy önerilir)`);
                }
            }
            console.log(`  Otomatik Kapan : ${autoShutdown ? 'Aktif (son pencere kapanınca süreç biter)' : 'Kapalı'}`);
            console.log('  Docker / Disk  : Kullanılmıyor (yalnızca geçici RAM)');
            console.log('  Çıkmak için    : Pencereyi kapatın veya Ctrl+C basın');
            console.log('');

            const handleSignal = (sig) => {
                console.log(`\n${sig} alındı, bellek temizlenip kapatılıyor...`);
                appInstance.shutdown(sig);
            };
            process.on('SIGINT', () => handleSignal('SIGINT'));
            process.on('SIGTERM', () => handleSignal('SIGTERM'));
            process.on('SIGHUP', () => handleSignal('SIGHUP'));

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
