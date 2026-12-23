#!/usr/bin/env bash
# Start or stop a throwaway Lite container for M0. Lab use only.
#   lite.sh start CONFIG_DIR BACKUP_DIR | lite.sh stop | lite.sh logs | lite.sh restore CONFIG_DIR BACKUP_DIR ARCHIVE [flags]
set -euo pipefail
: "${LITE_IMAGE:?set LITE_IMAGE to a digest-pinned image}"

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
    docker run -d --name m0-lite -p 127.0.0.1:8080:8080 "${common[@]}" \
      -v "$2:/etc/bitwarden" -v "$3:/backups" "$LITE_IMAGE" >/dev/null
    for _ in $(seq 90); do
      # Any answer below 500 from a request that needs the database means migrations are done.
      code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
        -d '{"email":"ready@example.com"}' http://localhost:8080/identity/accounts/prelogin/password || true)
      api=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/api/config || true)
      if [ "$code" = 200 ] && [ "$api" = 200 ]; then echo "ready after ${SECONDS}s"; exit 0; fi
      if docker logs m0-lite 2>&1 | grep -q 'entered FATAL state'; then break; fi
      sleep 2
    done
    echo "Lite did not become ready (identity $code, api $api)" >&2
    exit 1 ;;
  logs)
    docker logs --tail 80 m0-lite
    # Application errors go to files, not to the container's stdout.
    docker exec m0-lite sh -c 'for f in $(find /var/log/bitwarden -name "*.log" -size +0); do echo "=== $f"; head -n 60 "$f" | cut -c1-600; done' ;;
  stop) docker rm -f m0-lite >/dev/null ;;
  restore)
    mkdir -p "$2"
    docker run --rm "${common[@]}" -v "$2:/etc/bitwarden" -v "$3:/backups" \
      --entrypoint /restore-db.sh "$LITE_IMAGE" "/backups/$4" "${@:5}" ;;
  *) echo "unknown command $1" >&2; exit 2 ;;
esac
