#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
./packaging/check-documentation.sh
port=${1:-8090}
printf 'Aperçu local : http://127.0.0.1:%s/ (Ctrl+C pour quitter)\n' "$port"
exec python3 -m http.server "$port" --bind 127.0.0.1 --directory dist/documentation
