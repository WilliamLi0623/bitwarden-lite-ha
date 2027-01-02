#!/usr/bin/env bash
# Deploys the lab to real hosts and Cloudflare, or removes it again.
#   lab.sh plan      show what would change; changes nothing
#   lab.sh keys      create keys and build binaries in runs/lab
#   lab.sh cloud     create the R2 bucket, tunnels, DNS records and Workers
#   lab.sh nodes     install all three nodes
#   lab.sh seed      publish the first version, from synthetic data
#   lab.sh status    show the cluster and the services
#   lab.sh remove    undo everything, bucket contents included
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
case "${1:-}" in
  ""|-h|--help) sed -n '2,10p' "$0"; exit 2 ;;
esac
. "$here/lab.env"
work="$root/runs/lab"
image=ghcr.io/bitwarden/lite@sha256:6cbb03e10bf4ec85e92bc3fa39e94d9e90e8ea7cdd68e427340c67c50441e8a9
cloudflared_version=2026.12.0
declare -A cloudflared_sum=(
  [amd64]=55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef
  [arm64]=113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373)
all='a b c'
nodes="${LAB_NODES:-$all}" # LAB_NODES="b" acts on one node only
bucket=bwha-lab-bundles
# The same list that node-install.sh installs, so the preview cannot fall behind.
packages() { sed -n "s/^wanted='\(.*\)'\$/\1/p" "$here/node-install.sh"; }
host() { local name="HOST_${1^^}"; echo "${!name}"; }
origin() { echo "bwlab-$1.$DOMAIN"; }
remote() { ssh -o BatchMode=yes -o ConnectTimeout=10 "root@$(host "$1")" "${@:2}"; }
wrangler() { (cd "$root/edge" && node node_modules/wrangler/bin/wrangler.js "$@"); }
digest() { tr -d '\r\n' <"$1" | sha256sum | cut -d' ' -f1; }
hex_key() { [ -e "$1" ] || (umask 077; openssl rand -hex 32 >"$1"); }

# Refuse to point the lab scripts at non-lab or duplicate targets (F46).
require_lab_env() {
  local name value o
  for name in DOMAIN ENTRY_HOST COORDINATOR_HOST HOST_A HOST_B HOST_C; do
    [ -n "${!name:-}" ] || { echo "lab.env: $name is required" >&2; exit 1; }
  done
  for name in ENTRY_HOST COORDINATOR_HOST; do
    value="${!name}"
    case "${value,,}" in
      *lab*."${DOMAIN,,}") ;;
      *) echo "refusing non-lab hostname $name=$value (must include 'lab' under .$DOMAIN)" >&2; exit 1 ;;
    esac
  done
  [ "${ENTRY_HOST,,}" != "${COORDINATOR_HOST,,}" ] || { echo "lab.env: ENTRY_HOST and COORDINATOR_HOST must differ" >&2; exit 1; }
  for node in $all; do
    o=$(origin "$node")
    if [ "${ENTRY_HOST,,}" = "${o,,}" ] || [ "${COORDINATOR_HOST,,}" = "${o,,}" ]; then
      echo "lab.env: ENTRY_HOST/COORDINATOR_HOST collides with origin $o" >&2; exit 1
    fi
  done
  if [ "$HOST_A" = "$HOST_B" ] || [ "$HOST_A" = "$HOST_C" ] || [ "$HOST_B" = "$HOST_C" ]; then
    echo "lab.env: HOST_A, HOST_B and HOST_C must be distinct hosts" >&2; exit 1
  fi
}
require_lab_env
# Keys and Workers describe the whole cluster, so a subset is only for nodes.
case "${LAB_NODES:+${1:-}}" in ''|plan|nodes|status|remove) ;; *)
  echo "LAB_NODES works with plan, nodes, status and remove only" >&2; exit 1 ;; esac
[ -n "${nodes// /}" ] || { echo "LAB_NODES names no node" >&2; exit 1; }
for node in $nodes; do
  case " $all " in *" $node "*) ;; *) echo "LAB_NODES: unknown node $node" >&2; exit 1 ;; esac
done
# Whether this run covers the whole cluster, in whatever order it was named.
whole=1; for node in $all; do case " $nodes " in *" $node "*) ;; *) whole=0 ;; esac; done

case "${1:-}" in
plan)
  echo "Cloudflare:"
  echo "  R2 bucket     $bucket"
  echo "  Workers       bwha-lab-coordinator at $COORDINATOR_HOST, bwha-lab-entry at $ENTRY_HOST"
  for node in $nodes; do echo "  tunnel        bwha-lab-$node at $(origin "$node")"; done
  for node in $nodes; do
    echo "Node $node, $(host "$node"):"
    remote "$node" 'echo "  now           $(hostname), $(uname -m), $(free -m | awk "/^Mem/{print \$7}") MB available"
      missing=$(for p in '"$(packages)"'; do dpkg-query -W -f "\${Status}" "$p" 2>/dev/null | grep -q "ok installed" || echo "$p"; done)
      echo "  packages      $([ -z "$missing" ] || apt-get -s install --no-install-recommends $missing | awk "/^Inst / && \$3 !~ /^\[/{print \$2}" | tr "\n" " ")"
      ss -ltnH "sport = :8281 or sport = :8181" | sed "s/^/  PORT IN USE   /"'
    echo "  adds          user bwha-lab, /etc/bwha-lab, /usr/local/lib/bwha-lab, /var/lib/bwha-lab"
    echo "  services      bwha-lab-agent, bwha-lab-tunnel (loopback ports 8181 and 8281)"
  done ;;

keys)
  (umask 077; mkdir -p "$work/keys")
  (cd "$root" && go build -o "$work/lab.exe" ./cmd/gateway-lab)
  for arch in amd64 arm64; do
    (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$work/gateway-lab-$arch" ./cmd/gateway-lab)
    file="$work/cloudflared-$arch"
    [ -e "$file" ] || curl -fsSL -o "$file" "https://github.com/cloudflare/cloudflared/releases/download/$cloudflared_version/cloudflared-linux-$arch"
    echo "${cloudflared_sum[$arch]}  $file" | sha256sum -c --quiet
  done
  for node in $nodes offline; do
    [ -e "$work/keys/$node.key" ] || "$work/lab.exe" keygen -identity "$work/keys/$node.key" -recipients "$work/keys/recipients"
  done
  for node in admin monitor $nodes; do hex_key "$work/keys/$node.token"; done
  # The "Lab seed" workflow encrypts its result to this one.
  for file in seed.key:seed.crt seed.crt:seed.key; do # never replace half of a pair
    [ ! -e "$work/keys/${file%:*}" ] || [ -e "$work/keys/${file#*:}" ] || {
      echo "$work/keys has ${file%:*} but not ${file#*:}; restore it, or remove both" >&2; exit 1; }
  done
  [ -e "$work/keys/seed.crt" ] || (umask 077; MSYS2_ARG_CONV_EXCL=/CN= openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
    -subj /CN=bwha-lab-seed -keyout "$work/keys/seed.key" -out "$work/keys/seed.crt" 2>/dev/null)
  for node in $nodes; do hex_key "$work/keys/$node.entry"; done
  tokens='' entries='' origins=''
  for node in admin monitor $nodes; do tokens+="\"lab/$node\":\"$(digest "$work/keys/$node.token")\","; done
  for node in $nodes; do
    entries+="\"$node\":\"$(tr -d '\r\n' <"$work/keys/$node.entry")\","
    origins+="\"$node\":\"https://$(origin "$node")\","
  done
  # Secrets are strings that hold JSON.
  quote() { node -e 'process.stdout.write(JSON.stringify({ [process.argv[1]]: process.argv[2] }))' "$1" "$2"; }
  (umask 077
    quote NODE_TOKENS "{${tokens%,}}" >"$work/keys/coordinator.json"
    quote ORIGIN_KEYS "{${entries%,}}" >"$work/keys/entry.json")
  echo "{${origins%,}}" >"$work/origins.json"
  echo "keys are in $work/keys; keep them out of git" ;;

cloud)
  command -v cloudflared >/dev/null || { echo 'install cloudflared here first' >&2; exit 1; }
  wrangler r2 bucket list | grep -Eq "(^|[[:space:]])$bucket([[:space:]]|$)" || wrangler r2 bucket create "$bucket"
  wrangler deploy --env lab --config coordinator/wrangler.jsonc --domain "$COORDINATOR_HOST"
  wrangler secret bulk "$work/keys/coordinator.json" --env lab --config coordinator/wrangler.jsonc
  for node in $nodes; do
    if [ ! -e "$work/keys/tunnel-$node.json" ]; then
      cloudflared tunnel create --credentials-file "$work/keys/tunnel-$node.json" "bwha-lab-$node"
    fi
    tunnel_id=$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).TunnelID' "$work/keys/tunnel-$node.json")
    marker="$(origin "$node") $tunnel_id"
    if [ "$(cat "$work/keys/dns-$node.routed" 2>/dev/null || true)" != "$marker" ]; then
      # Refuses to replace a record that already exists.
      cloudflared tunnel route dns "bwha-lab-$node" "$(origin "$node")"
      printf '%s\n' "$marker" >"$work/keys/dns-$node.routed"
    fi
  done
  wrangler deploy --env lab --config entry/wrangler.jsonc --domain "$ENTRY_HOST" --var "ORIGINS:$(cat "$work/origins.json")"
  wrangler secret bulk "$work/keys/entry.json" --env lab --config entry/wrangler.jsonc ;;

nodes)
  stage=''
  trap '[ -n "${stage:-}" ] && rm -rf "$stage"' EXIT
  for node in $nodes; do
    case $(remote "$node" uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) exit 1 ;; esac
    stage="$work/stage-$node"
    rm -rf "$stage"; (umask 077; mkdir "$stage")
    cp "$work/gateway-lab-$arch" "$stage/gateway-lab"
    cp "$work/cloudflared-$arch" "$stage/cloudflared"
    cp "$work/keys/$node.key" "$stage/node.key"
    cp "$work/keys/$node.token" "$stage/node.token"
    cp "$work/keys/$node.entry" "$stage/entry.key"
    cp "$work/keys/recipients" "$stage/recipients"
    cp "$work/keys/tunnel-$node.json" "$stage/tunnel.json"
    cp "$here/node-install.sh" "$stage/"
    # The installation ID is made up, so the push relay stays off.
    printf '%s\n' "BW_DOMAIN=$ENTRY_HOST" BW_INSTALLATION_ID=11111111-1111-4111-8111-111111111111 \
      BW_INSTALLATION_KEY=synthetic globalSettings__pushRelayBaseUri= >"$stage/lite.env"
    tunnel=$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1])).TunnelID' "$work/keys/tunnel-$node.json")
    # On the 1 GB hosts Lite did not finish starting under a 600 MB limit, and
    # under 800 MB it needs swap. So bound the swap there instead. That caps
    # what the lab can take; it does not keep other services out of swap.
    small=$(remote "$node" "awk '/^MemTotal/{print (\$2 < 2000000)}' /proc/meminfo")
    # Lite also takes minutes to start there, so let a larger host go first.
    [ "$small" = 0 ] && swap=infinity yield='' || swap=600M yield=1
    printf '%s\n' MEMORY_MAX=800M "MEMORY_SWAP_MAX=$swap" "YIELD=$yield" "NODE=$node" "EDGE_URL=https://$COORDINATOR_HOST" "LITE_IMAGE=$image" \
      "ENTRY_HOST=$ENTRY_HOST" "TUNNEL_ID=$tunnel" "TUNNEL_HOST=$(origin "$node")" >"$stage/node.env"
    tar -C "$stage" -cf - . | remote "$node" 'set -e; umask 077; dir=$(mktemp -d); trap "rm -rf $dir" EXIT; tar -C "$dir" -xf -; bash "$dir/node-install.sh"'
    rm -rf "$stage"
    stage=''
  done ;;

seed)
  # Made by the "Lab seed" workflow, so no node has to run an extra Lite.
  rm -rf "$work/seed"; (umask 077; mkdir "$work/seed")
  trap 'rm -rf "$work/seed"' EXIT
  run=$(cd "$root" && gh run list -w lab-seed.yml --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')
  [ -n "$run" ] || { echo 'no successful lab-seed.yml run found; start one with:' >&2
    echo '  gh workflow run lab-seed.yml -f certificate="$(base64 <runs/lab/keys/seed.crt | tr -d "\n")"' >&2; exit 1; }
  (cd "$root" && gh run download "$run" -n lab-seed -D "$work/seed") || {
    echo "could not download lab-seed artifact from run $run (artifacts expire after 1 day; re-run Lab seed)" >&2; exit 1; }
  openssl cms -decrypt -binary -inform DER -in "$work/seed/seed.cms" -inkey "$work/keys/seed.key" -recip "$work/keys/seed.crt" |
    tar -C "$work/seed" -xf - || { echo "run $run was not encrypted to runs/lab/keys/seed.crt; start a new Lab seed with it" >&2; exit 1; }
  mkdir "$work/seed/config"; tar -C "$work/seed/config" -xzf "$work/seed/config.tar.gz"
  mv "$work/seed/ledger.json" "$work/ledger.json"
  "$work/lab.exe" init -edge "https://$COORDINATOR_HOST" -token "$work/keys/admin.token" \
    -recipients "$work/keys/recipients" -config "$work/seed/config"
  rm -rf "$work/seed" ;;

status)
  curl -fsS -H "Authorization: Bearer $(cat "$work/keys/monitor.token")" "https://$COORDINATOR_HOST/v1/status"; echo
  for node in $nodes; do
    echo "node $node: $(remote "$node" 'systemctl is-active bwha-lab-agent bwha-lab-tunnel | tr "\n" " "; journalctl -u bwha-lab-agent -n 1 -o cat')"
  done ;;

remove)
  for node in $nodes; do
    remote "$node" 'bash -s' <"$here/node-remove.sh" || echo "warning: could not remove lab from node $node ($(host "$node"))" >&2
  done
  # The Workers are shared: they stay while only some nodes are removed.
  if [ "$whole" = 1 ]; then
    wrangler delete --env lab --config entry/wrangler.jsonc --force || true
    wrangler delete --env lab --config coordinator/wrangler.jsonc --force || true
  fi
  for node in $nodes; do
    cloudflared tunnel delete --force "bwha-lab-$node" || true
    rm -f "$work/keys/dns-$node.routed"
  done
  if [ "$whole" = 1 ]; then
    echo "Left for you: empty and delete the R2 bucket $bucket, and the DNS records of the three tunnels."
  else
    echo "Left for you: the DNS records of the removed tunnels. The Workers and the R2 bucket $bucket are still in use."
  fi ;;

*) sed -n '2,10p' "$0"; exit 2 ;;
esac
