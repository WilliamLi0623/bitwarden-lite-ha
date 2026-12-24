#!/usr/bin/env bash
# Automatic takeover with real Lite: three nodes on one machine, both Workers in
# the local simulator with default timings, and one public address.
#   auto.sh KIND,KIND,... OUT.json     kinds: kill, freeze, unreachable
set -euo pipefail
: "${WORK:?}" "${LITE_IMAGE:?}"
here=$(cd "$(dirname "$0")" && pwd)
export LAB="$WORK/gateway-lab" EDGE=http://127.0.0.1:8788
mkdir -p "$WORK/keys"
for node in a b c offline; do "$LAB" keygen -identity "$WORK/keys/$node.key" -recipients "$WORK/keys/recipients"; done
tokens=''
for node in admin monitor a b c; do
  (umask 077; openssl rand -hex 32 >"$WORK/keys/$node.token")
  tokens+="\"lab/$node\":\"$(tr -d '\n' <"$WORK/keys/$node.token" | sha256sum | cut -d' ' -f1)\","
done
echo "NODE_TOKENS='{${tokens%,}}'" >"$WORK/keys/tokens.env"
entry_keys=''
for node in a b c; do
  (umask 077; openssl rand -hex 32 >"$WORK/keys/$node.entry")
  entry_keys+="\"$node\":\"$(tr -d '\n' <"$WORK/keys/$node.entry")\","
done
(umask 077; echo "ORIGIN_KEYS='{${entry_keys%,}}'" >"$WORK/keys/entry.env")
cat >"$WORK/lite.env" <<ENV
BW_DOMAIN=localhost
BW_INSTALLATION_ID=11111111-1111-4111-8111-111111111111
BW_INSTALLATION_KEY=synthetic
globalSettings__pushRelayBaseUri=
ENV

LAB_DETACHED=1 node "$here/../../edge/lab.mjs" --port 8788 --state "$WORK/cloud" --secrets "$WORK/keys/tokens.env" \
  --entry-port 8090 --entry-secrets "$WORK/keys/entry.env" --cluster lab \
  --origins '{"a":"http://127.0.0.1:8381","b":"http://127.0.0.1:8382","c":"http://127.0.0.1:8383"}' >"$WORK/simulator.log" 2>&1 &
simulator=$!
trap 'kill "$simulator" 2>/dev/null || true' EXIT
for _ in $(seq 200); do
  # Without an owner, a connected entry answers 503.
  [ "$(curl -s -o /dev/null -w '%{http_code}' "$EDGE/v1/status" || true)" = 401 ] &&
    [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/ || true)" = 503 ] && break
  sleep 0.3
done
export LAB_HTTPS_URL=https://localhost:8443 NODE_EXTRA_CA_CERTS="$WORK/tls.crt"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$WORK/tls.key" -out "$WORK/tls.crt" \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null

bash "$here/lite.sh" start "$WORK/seed" "$WORK/seed-backups"
node "$here/client.mjs" seed "$WORK/ledger.json"
bash "$here/lite.sh" stop
"$LAB" init -edge "$EDGE" -token "$WORK/keys/admin.token" -recipients "$WORK/keys/recipients" -config "$WORK/seed"
rm -rf "${WORK:?}/seed" "${WORK:?}/seed-backups"

LITE_URL=http://localhost:8090 node "$here/auto.mjs" "$WORK/ledger.json" "$@"
