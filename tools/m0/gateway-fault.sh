#!/usr/bin/env bash
# One fault round against real Lite: seed, write through the gateway, kill the
# old primary at STEP, throw its disk away, recover, and compare every item.
#   gateway-fault.sh STEP ACK|UNKNOWN present|absent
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

gateway=''
serve() { # CONFIG [flags]
  "$lab" serve -remote "$WORK/remote" -recipients "$to" -config "$1" "${@:2}" >>"$WORK/gateway.log" 2>&1 &
  gateway=$!
  for _ in $(seq 50); do
    curl -sf -o /dev/null http://localhost:8090/api/config && return
    kill -0 "$gateway" || break
    sleep 0.2
  done
  echo 'gateway did not start' >&2; tail -20 "$WORK/gateway.log" >&2; exit 1
}
stop_gateway() { kill -9 "$gateway" 2>/dev/null || true; wait "$gateway" 2>/dev/null || true; }
trap stop_gateway EXIT

# Registration and bulk import stay outside the gateway: v1 does not allow them.
bash "$here/lite.sh" start "$WORK/a" "$WORK/a-backups"
client seed "$WORK/ledger.json"
"$lab" init -remote "$WORK/remote" -recipients "$to" -config "$WORK/a"

serve "$WORK/a"
via_gateway crud "$WORK/ledger.json"
via_gateway verify "$WORK/ledger.json"
"$lab" compare -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/a"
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
must_fail "$lab" recover -remote "$WORK/remote" -identity "$WORK/keys/stranger.key" -config "$WORK/stranger"
[ ! -e "$WORK/stranger" ]
cp -r "$WORK/remote" "$WORK/tampered"
object="$WORK/tampered/objects/$(jq -r .head.key "$WORK/remote/coordinator.json")"
printf 'X' | dd of="$object" bs=1 seek=5000 conv=notrunc 2>/dev/null
must_fail "$lab" recover -remote "$WORK/tampered" -identity "$WORK/keys/standby.key" -config "$WORK/stranger"
[ ! -e "$WORK/stranger" ]

# Nothing stored is readable without a key, except age's own header. The half
# object of F04 counts too.
find "$WORK/remote/objects" -type f | while read -r file; do
  [ "$(head -c 21 "$file")" = age-encryption.org/v1 ] || { echo "plaintext object $file" >&2; exit 1; }
done

"$lab" recover -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/b"
# The offline key alone must be enough, using only the standard age tool and tar.
mkdir "$WORK/offline"
"$WORK/age" --decrypt -i "$WORK/keys/offline.key" "$WORK/remote/objects/$(jq -r .head.key "$WORK/remote/coordinator.json")" | tar xz -C "$WORK/offline"
"$lab" compare -remote "$WORK/remote" -identity "$WORK/keys/offline.key" -config "$WORK/offline"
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
"$lab" rekey -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -recipients "$WORK/keys/rotated"
must_fail "$lab" recover -remote "$WORK/remote" -identity "$WORK/keys/standby.key" -config "$WORK/stranger"
"$lab" recover -remote "$WORK/remote" -identity "$WORK/keys/next.key" -config "$WORK/c"
"$lab" compare -remote "$WORK/remote" -identity "$WORK/keys/next.key" -config "$WORK/b"

if [ "$outcome" = ACK ]; then fate='present (checked as acknowledged)'; fi
echo "PASS $step: $outcome attempt is $fate after recovery"
