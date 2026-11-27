#!/bin/sh
# Build if anything changed and start in the background: the same as `docker compose up -d --build`.
set -e
cd "$(dirname "$0")"
docker compose up -d --build
echo "Lakera Guard Tester: http://localhost:${PORT:-8765}   (logs: docker compose logs -f · stop: docker compose down)"
