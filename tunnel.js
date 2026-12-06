/**
 * tunnel.js
 * Hardened ephemeral HTTPS tunnel manager for SecureChat Local (Windows, Linux, Android Termux).
 *
 * - Zero-account HTTPS URLs (`cloudflared` Quick Tunnel with `localhost.run` SSH fallback).
 * - Tracks both pending and active child processes + download AbortController so `stop()`
 *   unconditionally kills everything with zero orphan processes.
 * - Hardens cloudflared download (strict GitHub release host allowlist, size limit,
 *   content-length / completion verification) and isolates SSH (`-F /dev/null`,
 *   `IdentityAgent=none`, `IdentitiesOnly=yes`) so user `~/.ssh` keys are never exposed.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const https = require('https');
const { spawn } = require('child_process');

const CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9][a-z0-9-]{2,}\.trycloudflare\.com\b/i;
// Strict lhr.life match avoids false-matching MOTD banner URLs like https://admin.localhost.run
const LOCALHOST_RUN_URL_RE = /https:\/\/[a-z0-9][a-z0-9-]{2,}\.lhr\.life\b/i;
const ALLOWED_DOWNLOAD_HOSTS = new Set([
    'github.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com',
    'github-releases.githubusercontent.com',
]);
const MAX_DOWNLOAD_BYTES = 120 * 1024 * 1024;
const DEFAULT_START_TIMEOUT_MS = 25_000;
const MAX_REDIRECTS = 5;

function parseTunnelUrlFromChunk(text, provider = 'auto') {
    if (typeof text !== 'string' || text.length === 0) return null;
    const patterns = provider === 'cloudflared'
        ? [CLOUDFLARE_URL_RE]
        : provider === 'ssh'
            ? [LOCALHOST_RUN_URL_RE]
            : [CLOUDFLARE_URL_RE, LOCALHOST_RUN_URL_RE];

    for (const re of patterns) {
        const match = text.match(re);
        if (!match) continue;
        try {
            const parsed = new URL(match[0]);
            if (parsed.protocol === 'https:' && parsed.hostname) {
                return {
                    url: `https://${parsed.host}`,
                    host: parsed.host.toLowerCase(),
                };
            }
        } catch {
            // Ignore malformed URL candidate
        }
    }
    return null;
}

function resolveCloudflaredDownloadAsset(platform = process.platform, arch = process.arch) {
    if (platform === 'linux') {
        if (arch === 'x64') return { asset: 'cloudflared-linux-amd64', binaryName: 'cloudflared' };
        if (arch === 'arm64') return { asset: 'cloudflared-linux-arm64', binaryName: 'cloudflared' };
        if (arch === 'arm') return { asset: 'cloudflared-linux-arm', binaryName: 'cloudflared' };
    }
    if (platform === 'win32') {
        if (arch === 'x64' || arch === 'arm64') {
            return { asset: 'cloudflared-windows-amd64.exe', binaryName: 'cloudflared.exe' };
        }
        if (arch === 'ia32') {
            return { asset: 'cloudflared-windows-386.exe', binaryName: 'cloudflared.exe' };
        }
    }
    return null;
}

function isExecutableFile(fullPath) {
    try {
        const stat = fs.statSync(fullPath);
        if (!stat.isFile()) return false;
        fs.accessSync(fullPath, process.platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
        return true;
    } catch {
        return false;
    }
}

function findExecutableInPath(binaryName) {
    const pathEnv = process.env.PATH || '';
    const dirs = pathEnv.split(path.delimiter).filter(Boolean);
    const candidates = process.platform === 'win32' && !binaryName.endsWith('.exe')
        ? [`${binaryName}.exe`, binaryName]
        : [binaryName];

    for (const dir of dirs) {
        for (const name of candidates) {
            const full = path.join(dir, name);
            if (isExecutableFile(full)) return full;
        }
    }
    return null;
}

function findCloudflaredBinary(binDir) {
    const systemBin = findExecutableInPath('cloudflared');
    if (systemBin) return systemBin;

    if (binDir) {
        const localName = process.platform === 'win32' ? 'cloudflared.exe' : 'cloudflared';
        const localPath = path.join(binDir, localName);
        if (isExecutableFile(localPath)) return localPath;
    }
    return null;
}

function downloadHttpsFile(url, destPath, signal = null, redirectsLeft = MAX_REDIRECTS) {
    return new Promise((resolve, reject) => {
        if (signal && signal.aborted) {
            reject(new Error('Download cancelled.'));
            return;
        }

        let parsed;
        try {
            parsed = new URL(url);
        } catch {
            reject(new Error('Invalid download URL.'));
            return;
        }
        if (parsed.protocol !== 'https:' || !ALLOWED_DOWNLOAD_HOSTS.has(parsed.hostname.toLowerCase())) {
            reject(new Error(`Disallowed download origin: ${parsed.hostname}`));
            return;
        }

        const req = https.get(parsed, { headers: { 'User-Agent': 'SecureChat-Local/2.1' } }, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
                res.resume();
                if (redirectsLeft <= 0) {
                    reject(new Error('Too many redirects while downloading cloudflared.'));
                    return;
                }
                let nextUrl;
                try {
                    nextUrl = new URL(res.headers.location, parsed).toString();
                } catch {
                    reject(new Error('Malformed redirect Location header.'));
                    return;
                }
                downloadHttpsFile(nextUrl, destPath, signal, redirectsLeft - 1).then(resolve, reject);
                return;
            }

            if (res.statusCode !== 200) {
                res.resume();
                reject(new Error(`Failed to download cloudflared (HTTP ${res.statusCode}).`));
                return;
            }

            const expectedLen = res.headers['content-length'] ? Number(res.headers['content-length']) : null;
            if (expectedLen !== null && (!Number.isFinite(expectedLen) || expectedLen <= 0 || expectedLen > MAX_DOWNLOAD_BYTES)) {
                res.resume();
                reject(new Error('Unexpected cloudflared binary size.'));
                return;
            }

            const tmpPath = `${destPath}.tmp-${process.pid}-${Date.now()}`;
            const out = fs.createWriteStream(tmpPath);
            let bytesWritten = 0;
            let settled = false;

            const fail = (err) => {
                if (settled) return;
                settled = true;
                res.destroy();
                out.destroy();
                fs.rmSync(tmpPath, { force: true });
                reject(err);
            };

            res.on('data', (chunk) => {
                bytesWritten += chunk.length;
                if (bytesWritten > MAX_DOWNLOAD_BYTES) {
                    fail(new Error('Downloaded binary exceeded maximum permitted size.'));
                }
            });

            res.pipe(out);

            out.on('finish', () => {
                if (settled) return;
                if (!res.complete || bytesWritten === 0 || (expectedLen !== null && bytesWritten !== expectedLen)) {
                    fail(new Error('Incomplete cloudflared download (truncated stream).'));
                    return;
                }
                out.close((closeErr) => {
                    if (closeErr) {
                        fail(closeErr);
                        return;
                    }
                    try {
                        if (process.platform !== 'win32') {
                            fs.chmodSync(tmpPath, 0o755);
                        }
                        fs.renameSync(tmpPath, destPath);
                        settled = true;
                        resolve(destPath);
                    } catch (renameErr) {
                        fail(renameErr);
                    }
                });
            });

            res.on('error', fail);
            out.on('error', fail);
        });

        const onAbort = () => {
            req.destroy(new Error('Download cancelled.'));
        };
        if (signal) {
            signal.addEventListener('abort', onAbort, { once: true });
        }

        req.setTimeout(30_000, () => {
            req.destroy(new Error('Timed out while downloading cloudflared.'));
        });
        req.on('error', (err) => {
            if (signal) signal.removeEventListener('abort', onAbort);
            reject(err);
        });
    });
}

async function ensureCloudflaredBinary(binDir, log, signal) {
    const existing = findCloudflaredBinary(binDir);
    if (existing) return existing;

    const spec = resolveCloudflaredDownloadAsset();
    if (!spec) return null;

    fs.mkdirSync(binDir, { recursive: true });
    const destPath = path.join(binDir, spec.binaryName);
    const downloadUrl = `https://github.com/cloudflare/cloudflared/releases/latest/download/${spec.asset}`;
    log(`[tunnel] Downloading official Cloudflare Quick Tunnel binary (${spec.asset})...`);
    await downloadHttpsFile(downloadUrl, destPath, signal);
    return destPath;
}

function killChildCleanly(child) {
    return new Promise((resolve) => {
        if (!child || child.exitCode !== null || child.signalCode !== null) {
            resolve();
            return;
        }

        let done = false;
        const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(hardTimer);
            resolve();
        };

        child.once('exit', finish);
        child.once('close', finish);

        const hardTimer = setTimeout(() => {
            try {
                child.kill('SIGKILL');
            } catch {
                // Already exited
            }
            finish();
        }, 1200);
        if (typeof hardTimer.unref === 'function') {
            hardTimer.unref();
        }

        try {
            child.kill('SIGTERM');
        } catch {
            finish();
        }
    });
}

function spawnTunnelProcess(command, args, provider, timeoutMs, onChildSpawned) {
    return new Promise((resolve, reject) => {
        let settled = false;
        let buffer = '';

        const child = spawn(command, args, {
            stdio: ['ignore', 'pipe', 'pipe'],
            windowsHide: true,
        });
        if (typeof onChildSpawned === 'function') {
            onChildSpawned(child);
        }

        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            killChildCleanly(child).finally(() => {
                reject(new Error(`Timed out waiting for ${provider} HTTPS tunnel URL.`));
            });
        }, timeoutMs);
        if (typeof timer.unref === 'function') {
            timer.unref();
        }

        const inspectChunk = (chunk) => {
            if (settled) return;
            const text = chunk.toString('utf8');
            buffer = (buffer + text).slice(-8192);
            const found = parseTunnelUrlFromChunk(buffer, provider);
            if (found) {
                settled = true;
                clearTimeout(timer);
                resolve({ child, provider, ...found });
            }
        };

        if (child.stdout) child.stdout.on('data', inspectChunk);
        if (child.stderr) child.stderr.on('data', inspectChunk);

        child.once('error', (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(err);
        });

        child.once('exit', (code) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(new Error(`${provider} tunnel exited early (code ${code ?? 'unknown'}).`));
        });
    });
}

function createTunnelManager(options = {}) {
    const binDir = options.binDir || path.join(__dirname, '.bin');
    const preferredProvider = options.preferredProvider || process.env.TUNNEL_PROVIDER || 'auto';
    const autoDownload = options.autoDownload !== false;
    const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_START_TIMEOUT_MS;
    const quiet = Boolean(options.quiet);
    const onUnexpectedClose = typeof options.onUnexpectedClose === 'function' ? options.onUnexpectedClose : null;

    const log = (...args) => {
        if (!quiet) console.log(...args);
    };

    let active = null;           // { child, url, host, provider }
    let pendingChild = null;     // child currently starting up (killed if stop() runs mid-start)
    let downloadAbort = null;    // AbortController for in-flight download
    let startPromise = null;
    let stopping = false;

    async function launchProvider(localPort, provider) {
        if (stopping) {
            throw new Error('Tunnel startup cancelled.');
        }

        if (provider === 'cloudflared') {
            downloadAbort = new AbortController();
            let binary;
            try {
                binary = autoDownload
                    ? await ensureCloudflaredBinary(binDir, log, downloadAbort.signal)
                    : findCloudflaredBinary(binDir);
            } finally {
                downloadAbort = null;
            }
            if (stopping) {
                throw new Error('Tunnel startup cancelled.');
            }
            if (!binary) {
                throw new Error(
                    process.platform === 'android'
                        ? 'cloudflared not found on Termux. Install with: pkg install cloudflared'
                        : 'cloudflared binary is unavailable on this platform.'
                );
            }
            return spawnTunnelProcess(
                binary,
                ['tunnel', '--no-autoupdate', '--url', `http://127.0.0.1:${localPort}`],
                'cloudflared',
                timeoutMs,
                (child) => {
                    pendingChild = child;
                }
            );
        }

        if (provider === 'ssh') {
            const sshBin = findExecutableInPath('ssh');
            if (!sshBin) {
                throw new Error('ssh client not found in PATH.');
            }
            const nullCfg = process.platform === 'win32' ? 'NUL' : '/dev/null';
            return spawnTunnelProcess(
                sshBin,
                [
                    '-F', nullCfg,
                    '-o', 'IdentityAgent=none',
                    '-o', 'IdentitiesOnly=yes',
                    '-o', 'StrictHostKeyChecking=accept-new',
                    '-o', 'BatchMode=yes',
                    '-o', 'ExitOnForwardFailure=yes',
                    '-o', 'ServerAliveInterval=20',
                    '-o', 'ServerAliveCountMax=3',
                    '-R', `80:127.0.0.1:${localPort}`,
                    'nokey@localhost.run',
                ],
                'ssh',
                timeoutMs,
                (child) => {
                    pendingChild = child;
                }
            );
        }

        throw new Error(`Unsupported tunnel provider: ${provider}`);
    }

    async function start(localPort) {
        if (active) {
            return { url: active.url, host: active.host, provider: active.provider };
        }
        if (startPromise) {
            return startPromise;
        }

        stopping = false;
        startPromise = (async () => {
            const order = preferredProvider === 'auto'
                ? ['cloudflared', 'ssh']
                : [preferredProvider];

            let lastErr = null;
            for (const provider of order) {
                if (stopping) {
                    throw new Error('Tunnel startup cancelled during shutdown.');
                }
                try {
                    const launched = await launchProvider(localPort, provider);
                    pendingChild = null;
                    if (stopping) {
                        await killChildCleanly(launched.child);
                        throw new Error('Tunnel startup cancelled during shutdown.');
                    }
                    active = launched;
                    launched.child.once('exit', () => {
                        if (active && active.child === launched.child) {
                            const closedProvider = active.provider;
                            active = null;
                            if (!stopping && onUnexpectedClose) {
                                onUnexpectedClose(closedProvider);
                            }
                        }
                    });
                    log(`[tunnel] Active (${launched.provider}): ${launched.url}`);
                    return { url: launched.url, host: launched.host, provider: launched.provider };
                } catch (err) {
                    pendingChild = null;
                    if (stopping) {
                        throw err;
                    }
                    lastErr = err;
                    log(`[tunnel] Provider ${provider} failed: ${err.message}`);
                }
            }
            throw lastErr || new Error('Unable to start HTTPS tunnel.');
        })();

        try {
            return await startPromise;
        } finally {
            startPromise = null;
        }
    }

    async function stop() {
        stopping = true;
        if (downloadAbort) {
            downloadAbort.abort();
            downloadAbort = null;
        }
        const inFlight = pendingChild;
        pendingChild = null;
        const current = active;
        active = null;

        await Promise.all([
            inFlight ? killChildCleanly(inFlight) : Promise.resolve(),
            current && current.child ? killChildCleanly(current.child) : Promise.resolve(),
        ]);

        if (current) {
            log(`[tunnel] Stopped (${current.provider}).`);
        }
    }

    function getStatus() {
        if (!active) return { active: false, url: null, host: null, provider: null };
        return {
            active: true,
            url: active.url,
            host: active.host,
            provider: active.provider,
        };
    }

    return {
        start,
        stop,
        getStatus,
    };
}

module.exports = {
    createTunnelManager,
    parseTunnelUrlFromChunk,
    resolveCloudflaredDownloadAsset,
    findCloudflaredBinary,
    isExecutableFile,
};
