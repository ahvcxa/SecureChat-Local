#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

if ! command -v node >/dev/null 2>&1; then
    printf '[HATA] Node.js bulunamadı.\n' >&2
    exit 1
fi

exec node scripts/phone-bridge.js "$@"
