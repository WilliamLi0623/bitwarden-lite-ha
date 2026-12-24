#!/usr/bin/env bash
# Two-step login through the gateway and across two takeovers.
set -euo pipefail
: "${WORK:?}" "${LITE_IMAGE:?}"
here=$(cd "$(dirname "$0")" && pwd)
lab="$WORK/gateway-lab"
# Bundles are encrypted to a standby and to an offline key. The primary gets
# only the public halves.
mkdir -p "$WORK/keys"
to="$WORK/keys/recipients"
for name in standby offline; do "$lab" keygen -identity "$WORK/keys/$name.key" -recipients "$to"; done
export LITE_URL=http://localhost:8090 LAB_HTTPS_URL=https://localhost:8443 NODE_EXTRA_CA_CERTS="$WORK/tls.crt"
gateway='' proxy=''
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null

serve() {
  "$lab" serve -remote "$WORK/remote" -recipients "$to" -config "$1" >>"$WORK/gateway.log" 2>&1 &
  gateway=$!
  for _ in $(seq 50); do curl -sf -o /dev/null http://localhost:8090/api/config && return; sleep 0.2; done
  tail -5 "$WORK/gateway.log" >&2; exit 1
}
stop_gateway() { kill -9 "$gateway" 2>/dev/null || true; wait "$gateway" 2>/dev/null || true; }
trap 'stop_gateway; kill "$proxy" 2>/dev/null || true' EXIT
takeover() { # OLD NEW
  "$lab" compare -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/$1"
  stop_gateway
  bash "$here/lite.sh" stop
  rm -rf "${WORK:?}/$1" "${WORK:?}/$1-backups"
  "$lab" recover -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/$2"
  bash "$here/lite.sh" start "$WORK/$2" "$WORK/$2-backups"
  serve "$WORK/$2"
}

bash "$here/lite.sh" start "$WORK/a" "$WORK/a-backups"
LITE_URL=http://localhost:8080 node "$here/client.mjs" seed "$WORK/ledger.json"
"$lab" init -remote "$WORK/remote" -recipients "$to" -config "$WORK/a"
serve "$WORK/a"
"$lab" tls -upstream http://127.0.0.1:8090 -listen 127.0.0.1:8443 -cert "$WORK/tls.crt" -key "$WORK/tls.key" >"$WORK/requests.log" 2>&1 &
proxy=$!

node "$here/two-factor.mjs" enable "$WORK/ledger.json"
takeover a b
node "$here/two-factor.mjs" after-takeover "$WORK/ledger.json"
takeover b c
node "$here/two-factor.mjs" after-recovery "$WORK/ledger.json"
node "$here/two-factor-web.mjs" enable "$WORK/ledger.json" "$WORK/shots"
node "$here/two-factor-web.mjs" login "$WORK/ledger.json" "$WORK/shots"
"$lab" compare -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/c"
echo 'PASS two-step login'
