#!/usr/bin/env bash
# One fault round against real Lite: seed, write through the gateway, kill the
# old primary at STEP, throw its disk away, recover, and compare every item.
#   gateway-fault.sh STEP ACK|UNKNOWN present|absent
# BACKEND=edge uses the coordinator Worker in the local Cloudflare simulator.
set -euo pipefail
step=$1 outcome=$2 fate=$3
: "${WORK:?}" "${LITE_IMAGE:?}"
here=$(cd "$(dirname "$0")" && pwd)
lab="$WORK/gateway-lab"
# Bundles are encrypted to a standby and to an offline key. The primary gets
# only the public halves.
mkdir -p "$WORK/keys"
to="$WORK/keys/recipients"
for name in standby offline; do "$lab" keygen -identity "$WORK/keys/$name.key" -recipients "$to"; done
client() { node "$here/client.mjs" "$@"; }
via_gateway() { LITE_URL=http://localhost:8090 client "$@"; }

gateway='' simulator=''
if [ "${BACKEND:-files}" = edge ]; then
  tokens=''
  for node in admin a b c; do
    (umask 077; openssl rand -hex 32 >"$WORK/keys/$node.token")
    tokens+="\"lab/$node\":\"$(tr -d '\n' <"$WORK/keys/$node.token" | sha256sum | cut -d' ' -f1)\","
  done
  echo "NODE_TOKENS='{${tokens%,}}'" >"$WORK/keys/tokens.env"
  LAB_DETACHED=1 node "$here/../../edge/lab.mjs" --port 8788 --state "$WORK/cloud" \
    --secrets "$WORK/keys/tokens.env" --lease 6000 >"$WORK/simulator.log" 2>&1 &
  simulator=$!
  for _ in $(seq 100); do curl -s -o /dev/null http://127.0.0.1:8788/v1/status && break; sleep 0.3; done
  at() { echo -edge http://127.0.0.1:8788 -token "$WORK/keys/$1.token" -claim "$WORK/$1.claim"; }
else
  at() { echo -remote "$WORK/remote"; }
fi
serve() { # CONFIG [flags]
  "$lab" serve $(at "$(basename "$1")") -recipients "$to" -config "$1" "${@:2}" >>"$WORK/gateway.log" 2>&1 &
  gateway=$!
  for _ in $(seq 100); do
    curl -sf -o /dev/null http://localhost:8090/api/config && return
    kill -0 "$gateway" || break
    sleep 0.2
  done
  echo 'gateway did not start' >&2; tail -20 "$WORK/gateway.log" >&2; exit 1
}
stop_gateway() { kill -9 "$gateway" 2>/dev/null || true; wait "$gateway" 2>/dev/null || true; }
trap 'stop_gateway; [ -z "$simulator" ] || kill "$simulator"' EXIT

# Registration and bulk import stay outside the gateway: v1 does not allow them.
bash "$here/lite.sh" start "$WORK/a" "$WORK/a-backups"
client seed "$WORK/ledger.json"
"$lab" init $(at admin) -recipients "$to" -config "$WORK/a"

serve "$WORK/a"
via_gateway crud "$WORK/ledger.json"
via_gateway verify "$WORK/ledger.json"
"$lab" compare $(at a) -identity "$WORK/keys/standby.key" -config "$WORK/a"
stop_gateway

if [ "$step" = responded ]; then serve "$WORK/a"; else serve "$WORK/a" -die-at "$step"; fi
via_gateway attempt "$WORK/ledger.json" "$outcome"
if [ "$step" = responded ]; then
  stop_gateway
else
  status=0; wait "$gateway" || status=$?
  [ "$status" = 99 ] || { echo "INVALID: fault $step was not hit (exit $status)" >&2; exit 1; }
fi

# The old primary and its disk are gone for good.
bash "$here/lite.sh" stop
rm -rf "${WORK:?}/a" "${WORK:?}/a-backups"

must_fail() { if "$@" >"$WORK/refused.log" 2>&1; then echo "accepted: $*" >&2; exit 1; fi; echo "refused as expected: $(tail -1 "$WORK/refused.log")"; }
"$lab" keygen -identity "$WORK/keys/stranger.key" -recipients "$WORK/keys/unused"
must_fail "$lab" recover $(at c) -identity "$WORK/keys/stranger.key" -config "$WORK/stranger"
[ ! -e "$WORK/stranger" ]
if [ -z "$simulator" ]; then
  cp -r "$WORK/remote" "$WORK/tampered"
  object="$WORK/tampered/objects/$(jq -r .head.key "$WORK/remote/coordinator.json")"
  printf 'X' | dd of="$object" bs=1 seek=5000 conv=notrunc 2>/dev/null
  must_fail "$lab" recover -remote "$WORK/tampered" -identity "$WORK/keys/standby.key" -config "$WORK/stranger"
  [ ! -e "$WORK/stranger" ]
  # Nothing stored is readable without a key, except age's own header. The half
  # object of F04 counts too.
  [ -n "$(find "$WORK/remote/objects" -type f -print -quit)" ] || { echo 'no stored object was found' >&2; exit 1; }
  find "$WORK/remote/objects" -type f | while read -r file; do
    [ "$(head -c 21 "$file")" = age-encryption.org/v1 ] || { echo "plaintext object $file" >&2; exit 1; }
  done
fi

"$lab" recover $(at b) -identity "$WORK/keys/standby.key" -config "$WORK/b"
# The offline key alone must be enough, using only the standard age tool and tar.
"$lab" fetch $(at b) -out "$WORK/head.age"
mkdir "$WORK/offline"
"$WORK/age" --decrypt -i "$WORK/keys/offline.key" "$WORK/head.age" | tar xz -C "$WORK/offline"
"$lab" compare $(at b) -identity "$WORK/keys/offline.key" -config "$WORK/offline"
bash "$here/lite.sh" start "$WORK/b" "$WORK/b-backups"
serve "$WORK/b"
via_gateway verify "$WORK/ledger.json" "$fate"
if [ -n "${BENCH_BPS:-}" ]; then
  stop_gateway
  serve "$WORK/b" -uplink-bps "$BENCH_BPS"
  via_gateway bench "$WORK/ledger.json" "$WORK/bench.json"
fi
# Replace the standby key: the new one works at once, the old one no longer does.
stop_gateway
"$lab" keygen -identity "$WORK/keys/next.key" -recipients "$WORK/keys/rotated"
tail -1 "$to" >>"$WORK/keys/rotated" # keep the offline key
"$lab" rekey $(at b) -identity "$WORK/keys/standby.key" -recipients "$WORK/keys/rotated"
must_fail "$lab" recover $(at c) -identity "$WORK/keys/standby.key" -config "$WORK/stranger"
"$lab" recover $(at c) -identity "$WORK/keys/next.key" -config "$WORK/c"
"$lab" compare $(at a) -identity "$WORK/keys/next.key" -config "$WORK/b"

if [ "$outcome" = ACK ]; then fate='present (checked as acknowledged)'; fi
echo "PASS $step: $outcome attempt is $fate after recovery"
