#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

if ! command -v node >/dev/null 2>&1; then
    printf '[HATA] Node.js bulunamadı. Lütfen Node.js 18.18+ (önerilen 20+) kurun.\n' >&2
    exit 1
fi

if [ ! -d "node_modules" ]; then
    printf '[Kurulum] Bağımlılıklar indiriliyor (yalnızca ilk çalıştırmada)...\n'
    npm install --omit=dev
fi

exec node scripts/launch.js "$@"
