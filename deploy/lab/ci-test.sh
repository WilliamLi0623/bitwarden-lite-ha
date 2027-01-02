#!/usr/bin/env bash
# Installs one node on this throwaway machine against the local simulator,
# checks what it does to the machine, then removes it. For CI only.
set -euo pipefail
: "${WORK:?}" "${LITE_IMAGE:?}" "${GITHUB_ACTIONS:?only for a throwaway CI machine}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
lab="$WORK/gateway-lab" edge=http://127.0.0.1:8788
say() { echo "deploy: $*"; }
die() { echo "deploy: FAILED $*" >&2; sudo journalctl -u bwha-lab-agent -n 60 --no-pager -o cat >&2 || true; exit 1; }

mkdir -p "$WORK/keys" "$WORK/stage"
for name in a offline; do "$lab" keygen -identity "$WORK/keys/$name.key" -recipients "$WORK/keys/recipients"; done
tokens=''
for name in admin monitor a; do
  (umask 077; openssl rand -hex 32 >"$WORK/keys/$name.token")
  tokens+="\"lab/$name\":\"$(tr -d '\n' <"$WORK/keys/$name.token" | sha256sum | cut -d' ' -f1)\","
done
echo "NODE_TOKENS='{${tokens%,}}'" >"$WORK/keys/tokens.env"
LAB_DETACHED=1 node "$root/edge/lab.mjs" --port 8788 --state "$WORK/cloud" --secrets "$WORK/keys/tokens.env" >"$WORK/simulator.log" 2>&1 &
trap 'kill %1 2>/dev/null || true' EXIT
for _ in $(seq 100); do curl -s -o /dev/null $edge/v1/status && break; sleep 0.3; done
bash "$root/tools/m0/lite.sh" start "$WORK/seed" "$WORK/seed-backups"
node "$root/tools/m0/client.mjs" seed "$WORK/ledger.json"
bash "$root/tools/m0/lite.sh" stop
"$lab" init -edge $edge -token "$WORK/keys/admin.token" -recipients "$WORK/keys/recipients" -config "$WORK/seed"

phase() { curl -s -H "Authorization: Bearer $(cat "$WORK/keys/monitor.token")" $edge/v1/status | jq -r '"\(.phase) \(.epoch)"'; }
wait_active() { # EPOCH
  for _ in $(seq 180); do [ "$(phase)" = "ACTIVE $1" ] && return; sleep 1; done
  die "epoch $1 did not become active, but $(phase)"
}
# Everything about the network that the node must leave alone.
network() {
  sudo iptables-save | grep -v '^#' | sed 's/\[[0-9:]*\]//'
  sudo ip6tables-save | grep -v '^#' | sed 's/\[[0-9:]*\]//'
  sudo nft list ruleset | sed -E 's/counter packets [0-9]+ bytes [0-9]+//'
  # This machine's own Docker bridge gains and loses its carrier, hence no "linkdown".
  sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
  ip -o link | awk '{print $2}'; ip route | sed 's/ linkdown//'; ip -6 route | grep -v expires | sed 's/ linkdown//'; ip rule
}
network >"$WORK/network.before"

cp "$lab" "$WORK/stage/gateway-lab"
cp "$WORK/keys/a.key" "$WORK/stage/node.key"
cp "$WORK/keys/a.token" "$WORK/stage/node.token"
openssl rand -hex 32 >"$WORK/stage/entry.key"
cp "$WORK/keys/recipients" "$here/node-install.sh" "$WORK/stage/"
printf '%s\n' BW_DOMAIN=localhost BW_INSTALLATION_ID=11111111-1111-4111-8111-111111111111 \
  BW_INSTALLATION_KEY=synthetic globalSettings__pushRelayBaseUri= >"$WORK/stage/lite.env"
printf '%s\n' NODE=a EDGE_URL=$edge "LITE_IMAGE=$LITE_IMAGE" NO_TUNNEL=1 YIELD=0 >"$WORK/stage/node.env"
sudo useradd --system bwha-lab
sudo bash "$WORK/stage/node-install.sh" && die 'an existing account was taken over'
sudo test ! -e /etc/bwha-lab || die 'the refused installation left files'
sudo userdel bwha-lab
sudo bash "$WORK/stage/node-install.sh"
wait_active 1
grep -q -- -yield /etc/systemd/system/bwha-lab-agent.service && die 'the node yields without being told to'
say "active under systemd with rootless Podman"

network >"$WORK/network.after"
if ! diff -u "$WORK/network.before" "$WORK/network.after"; then
  die 'the network configuration changed'
fi
say 'firewall, forwarding, interfaces and routes are unchanged'
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8281/api/config)" = 404 ] || die 'an unsigned request was not refused'
ss -ltnH 'sport = :8181 or sport = :8281' | awk '{print $4}' | grep -v '^127\.0\.0\.1:' && die 'a port is open beyond loopback'
found=$(sudo find / -xdev \( -path /proc -o -path "$WORK" \) -prune -o -name 'vault.db*' -print 2>/dev/null)
[ -z "$found" ] || die "decrypted data on disk: $found"
sudo test -e /run/bwha-lab/node/epoch-1/vault.db || die 'the decrypted vault is not where it should be'
say 'decrypted data exists only in memory'
say "memory $(systemctl show bwha-lab-agent -p MemoryCurrent --value | numfmt --to=iec) now, $(systemctl show bwha-lab-agent -p MemoryPeak --value | numfmt --to=iec) at most"

sudo systemctl kill -s SIGKILL --kill-whom=main bwha-lab-agent
sleep 2
pgrep -u bwha-lab -f 'dotnet|nginx' >/dev/null && die 'Lite outlived the agent'
wait_active 2
say 'recovered after the agent was killed'

echo YIELD=1 >>"$WORK/stage/node.env" # alone, so it must still take over
sudo sh -c 'umask 077; exec bash "$1"' sh "$WORK/stage/node-install.sh" # as lab.sh runs it
wait_active 3
grep -q -- ' -yield$' /etc/systemd/system/bwha-lab-agent.service || die 'the node was not told to yield'
say 'installing again works, and a yielding node takes over when it is alone'
# Everything of the lab user must belong to one of the two services.
stray=$(for pid in $(pgrep -u bwha-lab); do
  sudo grep -q 'bwha-lab-\(agent\|tunnel\)\.service' "/proc/$pid/cgroup" 2>/dev/null || ps -ww -o pid=,args= -p "$pid" || true
done)
[ -z "$stray" ] || die "installing left processes behind: $stray"
say 'no process is left outside the services'
[ "$(stat -c %a /etc/systemd/system/bwha-lab-agent.service)" = 644 ] || die 'the unit file is not world-readable'

# A planned stop must signal the agent alone, so that Lite can still answer the
# requests that are running. A stand-in process inside the service shows which
# signal the others get: it notes a SIGTERM, and can do nothing about a SIGKILL.
sudo rm -f /tmp/bwha-canary.term /tmp/bwha-canary.ready
# One process without children, so that moving it moves all of it.
sudo runuser -u bwha-lab -- python3 -c 'import pathlib, signal, sys, time
signal.signal(signal.SIGTERM, lambda *_: (pathlib.Path("/tmp/bwha-canary.term").touch(), sys.exit(0)))
pathlib.Path("/tmp/bwha-canary.ready").touch()
time.sleep(10**6)  # bwha-canary' </dev/null >/dev/null 2>&1 &
canary=''
for _ in $(seq 40); do # ready means that its signal handler is in place
  sudo test -e /tmp/bwha-canary.ready && canary=$(pgrep -u bwha-lab -f 'bwha-canary' | head -1 || true)
  [ -n "$canary" ] && break
  sleep 0.5
done
[ -n "$canary" ] || die 'the stand-in process did not start'
echo "$canary" | sudo tee /sys/fs/cgroup/system.slice/bwha-lab-agent.service/cgroup.procs >/dev/null
since=$(date '+%Y-%m-%d %H:%M:%S')
sudo systemctl stop bwha-lab-agent
sleep 1
sudo test ! -e /tmp/bwha-canary.term || die 'a planned stop sent SIGTERM to every process, not only to the agent'
left=$(pgrep -u bwha-lab -a || true)
[ -z "$left" ] || die "a planned stop left processes behind: $left"
log=$(sudo journalctl -u bwha-lab-agent -o cat --since "$since")
case "$log" in *'"reason":"asked to stop"'*) ;; *) die 'the agent did not step down by itself' ;; esac
[ "$(systemctl show bwha-lab-agent -p Result --value)" = success ] || die "the stop ended as $(systemctl show bwha-lab-agent -p Result --value)"
say 'a planned stop signals the agent alone and leaves nothing behind'
sudo systemctl start bwha-lab-agent
wait_active 4

sudo bash "$here/node-remove.sh"
id bwha-lab 2>/dev/null && die 'the user is still there'
for path in /etc/bwha-lab /usr/local/lib/bwha-lab /var/lib/bwha-lab /run/bwha-lab /etc/systemd/system/bwha-lab-agent.service; do
  sudo test ! -e "$path" || die "$path is still there"
done
network >"$WORK/network.end"
diff "$WORK/network.before" "$WORK/network.end" || die 'removal left network changes'
echo 'PASS node install and removal'
