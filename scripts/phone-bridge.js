#!/usr/bin/env node
/**
 * scripts/phone-bridge.js
 * Cross-platform (Windows & Linux) USB ADB bridge for hosting SecureChat Local
 * on a USB-connected Android phone (Termux) while using it seamlessly from a PC browser.
 *
 * - Verifies ADB device authorization.
 * - Forwards local PC port to the phone over USB (`adb forward tcp:<port> tcp:<port>`).
 * - Opens `http://127.0.0.1:<port>` on the PC so the PC user gets host controls and
 *   copies the phone's public HTTPS invite link for friends in any location.
 * - Cleans up USB port forwarding cleanly on exit.
 */

'use strict';

const { spawnSync, spawn } = require('child_process');
const { findExecutableInPath, readPortArg } = require('./launch.js');

function openBrowserSimple(url) {
    const spawnSafe = (cmd, args, extra = {}) => {
        try {
            const child = spawn(cmd, args, { detached: true, stdio: 'ignore', ...extra });
            child.on('error', () => console.log(`Tarayıcıda şu adresi açın: ${url}`));
            child.unref();
            return true;
        } catch {
            return false;
        }
    };

    if (process.platform === 'win32') {
        spawnSafe('cmd', ['/c', 'start', '', url], { windowsHide: true });
        return;
    }
    if (process.platform === 'darwin') {
        spawnSafe('open', [url]);
        return;
    }

    const candidates = ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable', 'brave', 'brave-browser'];
    for (const bin of candidates) {
        const resolved = findExecutableInPath(bin);
        if (resolved) {
            spawnSafe(resolved, [`--app=${url}`]);
            return;
        }
    }

    const xdg = findExecutableInPath('xdg-open');
    if (xdg) {
        spawnSafe(xdg, [url]);
        return;
    }
    console.log(`Tarayıcıda şu adresi açın: ${url}`);
}

function parseAdbDevices(output) {
    const devices = [];
    for (const line of String(output || '').split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('List of devices') || trimmed.startsWith('*')) continue;
        const parts = trimmed.split(/\s+/);
        if (parts.length >= 2) {
            devices.push({ serial: parts[0], state: parts[1] });
        }
    }
    return devices;
}

async function checkPhoneServerHealth(port) {
    try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 2500);
        const res = await fetch(`http://127.0.0.1:${port}/api/health`, { signal: controller.signal });
        clearTimeout(timer);
        if (!res.ok) return null;
        return await res.json();
    } catch {
        return null;
    }
}

async function runBridge() {
    const argv = process.argv.slice(2);
    const flags = new Set(argv);
    const port = readPortArg(argv, process.env.PORT);
    const shouldOpen = !flags.has('--no-open');

    const adbBin = findExecutableInPath('adb');
    if (!adbBin) {
        console.error('[HATA] adb bulunamadı. Android Platform Tools (adb) kurun.');
        process.exit(1);
    }

    const listRes = spawnSync(adbBin, ['devices'], { encoding: 'utf8' });
    if (listRes.status !== 0) {
        console.error('[HATA] adb devices çalıştırılamadı:', (listRes.stderr || '').trim());
        process.exit(1);
    }

    const devices = parseAdbDevices(listRes.stdout);
    const readyDevice = devices.find((d) => d.state === 'device');
    const unauthorizedDevice = devices.find((d) => d.state === 'unauthorized');

    if (!readyDevice) {
        if (unauthorizedDevice) {
            console.error(`[UYARI] USB telefon (${unauthorizedDevice.serial}) yetkisiz görünüyor.`);
            console.error('        Telefon ekranındaki "USB hata ayıklamaya izin ver" onayına dokunup tekrar deneyin.');
        } else {
            console.error('[HATA] USB üzerinden bağlı Android cihaz bulunamadı.');
        }
        process.exit(1);
    }

    const fwdRes = spawnSync(adbBin, ['-s', readyDevice.serial, 'forward', `tcp:${port}`, `tcp:${port}`], {
        encoding: 'utf8',
    });
    if (fwdRes.status !== 0) {
        console.error('[HATA] USB port yönlendirmesi kurulamadı:', (fwdRes.stderr || '').trim());
        process.exit(1);
    }

    const cleanupForward = () => {
        spawnSync(adbBin, ['-s', readyDevice.serial, 'forward', '--remove', `tcp:${port}`], { stdio: 'ignore' });
    };

    const health = await checkPhoneServerHealth(port);
    const url = `http://127.0.0.1:${port}`;

    if (!health || !health.ok) {
        console.log('');
        console.log(`  USB köprüsü hazır (${readyDevice.serial} ➔ ${url}), ancak telefonda sunucu henüz açık değil.`);
        console.log('  Telefonunuzda Termux içinde şu komutu çalıştırın:');
        console.log('');
        console.log('    ./scripts/termux-setup.sh');
        console.log('');
        console.log('  Ardından bu köprüyü tekrar başlatın.');
        console.log('');
        cleanupForward();
        process.exit(1);
    }

    console.log('');
    console.log('  SecureChat Local — USB Sunucu Telefon Köprüsü');
    console.log(`  Cihaz          : ${readyDevice.serial}`);
    console.log(`  PC Adresi      : ${url}`);
    if (health.publicUrl) {
        console.log(`  Uzak HTTPS     : ${health.publicUrl}`);
    }
    console.log('  Çıkmak için    : Ctrl+C (veya arayüzden Sunucuyu Kapat)');
    console.log('');

    if (shouldOpen) {
        openBrowserSimple(url);
    }

    const exitClean = () => {
        cleanupForward();
        console.log('\nUSB port yönlendirmesi kapatıldı.');
        process.exit(0);
    };

    process.on('SIGINT', exitClean);
    process.on('SIGTERM', exitClean);
    process.on('SIGHUP', exitClean);

    // Monitor phone server liveness; exit bridge automatically once phone server stops
    const poll = setInterval(async () => {
        const alive = await checkPhoneServerHealth(port);
        if (!alive || !alive.ok) {
            clearInterval(poll);
            cleanupForward();
            console.log('Telefondaki sunucu kapandı — USB köprüsü sonlandırıldı.');
            process.exit(0);
        }
    }, 4000);
}

if (require.main === module) {
    runBridge();
}

module.exports = { parseAdbDevices };
