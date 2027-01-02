#!/usr/bin/env bash
# Start or stop a throwaway Lite container for M0. Lab use only.
#   lite.sh start CONFIG_DIR BACKUP_DIR | lite.sh stop | lite.sh logs | lite.sh restore CONFIG_DIR BACKUP_DIR ARCHIVE [flags]
set -euo pipefail
: "${LITE_IMAGE:?set LITE_IMAGE to a digest-pinned image}"
container=${LITE_CONTAINER:-m0-lite}
port=${LITE_PORT:-8080}

common=(
  -e PUID="$(id -u)" -e PGID="$(id -g)"
  -e BW_DOMAIN=localhost -e BW_DB_PROVIDER=sqlite
  # Not a registered installation. Lite refuses to start with an all-zero ID, and
  # the relay is off so this made-up one is never sent to Bitwarden.
  -e BW_INSTALLATION_ID=11111111-1111-4111-8111-111111111111 -e BW_INSTALLATION_KEY=synthetic
  -e globalSettings__pushRelayBaseUri=
  # Lab only: returns the registration token directly instead of mailing it.
  -e globalSettings__enableEmailVerification=false
)

case "$1" in
  start)
    mkdir -p "$2" "$3"
    docker run -d --name "$container" -p "127.0.0.1:$port:8080" "${common[@]}" \
      -v "$2:/etc/bitwarden" -v "$3:/backups" "$LITE_IMAGE" >/dev/null
    # Lite answers 200 while migrations are still running, so HTTP alone is not
    # readiness. Also require the applied-migration count to hold still for 10s.
    # Count only while both answer 200: an nginx worker that could not reach the
    # backends while they started keeps answering 502 for 10s, whatever the
    # others say.
    last='' stable=0
    for _ in $(seq 90); do
      code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
        -d '{"email":"ready@example.com"}' "http://localhost:$port/identity/accounts/prelogin/password" || true)
      api=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$port/api/config" || true)
      applied=$(docker exec "$container" sqlite3 -readonly /etc/bitwarden/vault.db \
        'SELECT count(*) FROM __EFMigrationsHistory' 2>/dev/null || true)
      if [ -n "$applied" ] && [ "$applied" = "$last" ] && [ "$code" = 200 ] && [ "$api" = 200 ]; then stable=$((stable + 1)); else stable=0; fi
      last=$applied
      if [ "$stable" -ge 6 ]; then
        echo "ready after ${SECONDS}s with $applied migrations"; exit 0
      fi
      if docker logs "$container" 2>&1 | grep -q 'entered FATAL state'; then break; fi
      sleep 2
    done
    echo "Lite did not become ready (identity $code, api $api)" >&2
    exit 1 ;;
  logs)
    docker logs --tail 80 "$container"
    # Application errors go to files, not to the container's stdout.
    docker exec "$container" sh -c 'for f in $(find /var/log/bitwarden -name "*.log" -size +0); do echo "=== $f"; head -n 60 "$f" | cut -c1-600; done' ;;
  stop) docker rm -f "$container" >/dev/null ;;
  restore)
    mkdir -p "$2"
    docker run --rm "${common[@]}" -v "$2:/etc/bitwarden" -v "$3:/backups" \
      --entrypoint /restore-db.sh "$LITE_IMAGE" "/backups/$4" "${@:5}" ;;
  *) echo "unknown command $1" >&2; exit 2 ;;
esac
