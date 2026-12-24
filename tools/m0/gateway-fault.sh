#!/usr/bin/env bash
# One fault round against real Lite: seed, write through the gateway, kill the
# old primary at STEP, throw its disk away, recover, and compare every item.
#   gateway-fault.sh STEP ACK|UNKNOWN present|absent
set -euo pipefail
step=$1 outcome=$2 fate=$3
: "${WORK:?}" "${LITE_IMAGE:?}"
here=$(cd "$(dirname "$0")" && pwd)
lab="$WORK/gateway-lab"
client() { node "$here/client.mjs" "$@"; }
via_gateway() { LITE_URL=http://localhost:8090 client "$@"; }

gateway=''
serve() { # CONFIG [flags]
  "$lab" serve -remote "$WORK/remote" -config "$1" "${@:2}" >>"$WORK/gateway.log" 2>&1 &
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
"$lab" init -remote "$WORK/remote" -config "$WORK/a"

serve "$WORK/a"
via_gateway crud "$WORK/ledger.json"
via_gateway verify "$WORK/ledger.json"
"$lab" compare -remote "$WORK/remote" -config "$WORK/a"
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

"$lab" recover -remote "$WORK/remote" -config "$WORK/b"
bash "$here/lite.sh" start "$WORK/b" "$WORK/b-backups"
serve "$WORK/b"
via_gateway verify "$WORK/ledger.json" "$fate"
if [ -n "${BENCH_BPS:-}" ]; then
  stop_gateway
  serve "$WORK/b" -uplink-bps "$BENCH_BPS"
  via_gateway bench "$WORK/ledger.json" "$WORK/bench.json"
fi
if [ "$outcome" = ACK ]; then fate='present (checked as acknowledged)'; fi
echo "PASS $step: $outcome attempt is $fate after recovery"
