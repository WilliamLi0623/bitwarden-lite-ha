#!/usr/bin/env bash
# Automatic takeover with real Lite: three nodes on one machine, a simulated
# coordinator with its default timings, and one public address.
#   auto.sh ROUNDS OUT.json
set -euo pipefail
: "${WORK:?}" "${LITE_IMAGE:?}"
here=$(cd "$(dirname "$0")" && pwd)
export LAB="$WORK/gateway-lab" EDGE=http://127.0.0.1:8788
mkdir -p "$WORK/keys"
for node in a b c offline; do "$LAB" keygen -identity "$WORK/keys/$node.key" -recipients "$WORK/keys/recipients"; done
tokens=''
for node in admin router a b c; do
  (umask 077; openssl rand -hex 32 >"$WORK/keys/$node.token")
  tokens+="\"lab/$node\":\"$(tr -d '\n' <"$WORK/keys/$node.token" | sha256sum | cut -d' ' -f1)\","
done
echo "NODE_TOKENS='{${tokens%,}}'" >"$WORK/keys/tokens.env"
cat >"$WORK/lite.env" <<ENV
BW_DOMAIN=localhost
BW_INSTALLATION_ID=11111111-1111-4111-8111-111111111111
BW_INSTALLATION_KEY=synthetic
globalSettings__pushRelayBaseUri=
ENV

LAB_DETACHED=1 node "$here/../../edge/coordinator/lab.mjs" --port 8788 --state "$WORK/cloud" --tokens "$WORK/keys/tokens.env" >"$WORK/simulator.log" 2>&1 &
simulator=$!
trap 'kill "$simulator" 2>/dev/null || true' EXIT
for _ in $(seq 100); do curl -s -o /dev/null "$EDGE/v1/status" && break; sleep 0.3; done

bash "$here/lite.sh" start "$WORK/seed" "$WORK/seed-backups"
node "$here/client.mjs" seed "$WORK/ledger.json"
bash "$here/lite.sh" stop
"$LAB" init -edge "$EDGE" -token "$WORK/keys/admin.token" -recipients "$WORK/keys/recipients" -config "$WORK/seed"
rm -rf "${WORK:?}/seed" "${WORK:?}/seed-backups"

LITE_URL=http://localhost:8090 node "$here/auto.mjs" "$WORK/ledger.json" "$@"
