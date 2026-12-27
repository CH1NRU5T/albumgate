#!/bin/sh
# Runs the browser tests against real Ente. Needs only Docker.
# KEEP=1 leaves the stack running; extra arguments go to Playwright.
set -e
cd "$(dirname "$0")"
[ -n "$KEEP" ] || trap 'docker compose down -v >/dev/null 2>&1' EXIT
mkdir -p .bin test-results
# Kept between runs because the databases remember it.
[ -s .bin/pw ] || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > .bin/pw
export E2E_PASSWORD="$(cat .bin/pw)"
docker compose build -q albumgate
docker compose up -d --quiet-pull
docker compose cp albumgate:/albumgate .bin/albumgate
MUSEUM_IP="$(docker compose exec -T museum hostname -i | cut -d ' ' -f 1)"
docker run --rm --init -e MUSEUM_IP="$MUSEUM_IP" --network host --ipc host -v "$PWD:/src:ro" -v "$PWD/test-results:/results" \
  -v albumgate-e2e_gate:/data mcr.microsoft.com/playwright:v1.61.0-noble sh -c '
    mkdir /e2e && cd /e2e && cp -r /src/package*.json /src/*.js /src/.bin . && chmod +x .bin/albumgate
    npm ci --no-audit --no-fund --loglevel=error --no-update-notifier
    for i in $(seq 60); do curl -sf -o /dev/null localhost:28000/api/ping && curl -sf -o /dev/null localhost:23000 && break; sleep 1; done
    exec npx playwright test --output /results "$@"' sh "$@"
