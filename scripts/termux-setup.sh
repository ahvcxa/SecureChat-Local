#!/usr/bin/env sh
# Android Termux 1-command host script for SecureChat Local.
# Starts the ephemeral server + HTTPS tunnel on the phone; stops everything cleanly on exit.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_DIR"

if ! command -v node >/dev/null 2>&1; then
    if command -v pkg >/dev/null 2>&1; then
        printf '[Termux] Node.js kuruluyor...\n'
        pkg install -y nodejs-lts
    else
        printf '[HATA] Node.js bulunamadı. Termux içinde: pkg install nodejs-lts\n' >&2
        exit 1
    fi
fi

if ! command -v cloudflared >/dev/null 2>&1 && ! command -v ssh >/dev/null 2>&1; then
    if command -v pkg >/dev/null 2>&1; then
        printf '[Termux] Uzak HTTPS tüneli için cloudflared kuruluyor...\n'
        pkg install -y cloudflared || pkg install -y openssh
    fi
fi

if [ ! -d "node_modules" ]; then
    printf '[Termux] Bağımlılıklar indiriliyor...\n'
    npm install --omit=dev
fi

exec node scripts/launch.js --no-open --no-auto-shutdown --tunnel "$@"
