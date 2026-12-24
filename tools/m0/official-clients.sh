#!/usr/bin/env bash
# Run the official CLI and web vault against Lite.
#   official-clients.sh direct    control: no gateway
#   official-clients.sh gateway   through the gateway, then across a takeover and a slow uplink
set -euo pipefail
mode=$1
: "${WORK:?}" "${LITE_IMAGE:?}"
here=$(cd "$(dirname "$0")" && pwd)
lab="$WORK/gateway-lab"
# Bundles are encrypted to a standby and to an offline key. The primary gets
# only the public halves.
mkdir -p "$WORK/keys"
to="$WORK/keys/recipients"
for name in standby offline; do "$lab" keygen -identity "$WORK/keys/$name.key" -recipients "$to"; done
export LAB_HTTPS_URL=https://localhost:8443 NODE_EXTRA_CA_CERTS="$WORK/tls.crt"
gateway=''

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null

wait_for() { for _ in $(seq 50); do curl -sfk -o /dev/null "$1/api/config" && return; sleep 0.2; done; echo "$1 is not ready" >&2; exit 1; }
serve() {
  "$lab" serve -remote "$WORK/remote" -recipients "$to" -config "$1" "${@:2}" >>"$WORK/gateway.log" 2>&1 &
  gateway=$!
  wait_for http://localhost:8090
}
stop_gateway() { [ -z "$gateway" ] || { kill -9 "$gateway" 2>/dev/null; wait "$gateway" 2>/dev/null; } || true; gateway=''; }

bash "$here/lite.sh" start "$WORK/a" "$WORK/a-backups"
node "$here/client.mjs" seed "$WORK/ledger.json"
front=http://127.0.0.1:8080
if [ "$mode" = gateway ]; then
  "$lab" init -remote "$WORK/remote" -recipients "$to" -config "$WORK/a"
  serve "$WORK/a" -audit-reads
  front=http://127.0.0.1:8090
fi
"$lab" tls -upstream "$front" -listen 127.0.0.1:8443 -cert "$WORK/tls.crt" -key "$WORK/tls.key" >"$WORK/requests.log" 2>&1 &
proxy=$!
trap 'stop_gateway; kill "$proxy" 2>/dev/null || true' EXIT
wait_for https://localhost:8443

icon=$(curl -sk -o "$WORK/icon" -w '%{http_code} %{content_type}' "$LAB_HTTPS_URL/icons/bitwarden.com/icon.png")
echo "web icon: $icon"
[[ $icon == '200 image/'* ]] || { echo 'icon was not served' >&2; exit 1; }

# Run both even if one fails, to learn as much as possible from a round.
status=0
node "$here/official-cli.mjs" full "$WORK/ledger.json" || status=1
node "$here/official-web.mjs" "$WORK/ledger.json" "$WORK/shots" || status=1
# Through the same front door: a direct sign-in would write behind the gateway.
LITE_URL=$front node "$here/client.mjs" verify "$WORK/ledger.json" || status=1
[ "$status" = 0 ] || exit 1
[ "$mode" = gateway ] || { echo 'PASS control'; exit 0; }

"$lab" compare -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/a"
stop_gateway
bash "$here/lite.sh" stop
rm -rf "${WORK:?}/a" "${WORK:?}/a-backups"
"$lab" recover -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/b"
bash "$here/lite.sh" start "$WORK/b" "$WORK/b-backups"
serve "$WORK/b"
node "$here/official-cli.mjs" resume "$WORK/ledger.json"
stop_gateway
serve "$WORK/b" -uplink-bps "${SLOW_BPS:-80000}"
node "$here/official-cli.mjs" slow "$WORK/ledger.json"
echo 'PASS gateway'
