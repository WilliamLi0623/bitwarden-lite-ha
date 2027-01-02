#!/usr/bin/env bash
# Runs as root on one lab node, from a directory that lab.sh filled. Safe to
# repeat. It adds packages, one user and two services. It does not touch the
# firewall, routing, kernel settings or any existing service.
set -euo pipefail
# The caller unpacks secrets under a tight umask. Units and package files must
# stay readable; every secret below gets its mode set explicitly.
umask 022
cd "$(dirname "$0")"
. ./node.env # NODE EDGE_URL LITE_IMAGE, and TUNNEL_ID TUNNEL_HOST unless NO_TUNNEL
# YIELD=1, and only 1, makes this node let other standbys take over first.
user=bwha-lab etc=/etc/bwha-lab lib=/usr/local/lib/bwha-lab home=/var/lib/bwha-lab
port=8281

if [ -e /etc/bwha-lab ] && [ ! -e "$etc/installed-by-lab" ]; then
  echo "$etc exists but was not made by this script" >&2; exit 1
fi
# Removing the lab deletes this account, so never adopt someone else's.
if [ ! -e "$etc/installed-by-lab" ] && id "$user" >/dev/null 2>&1; then
  echo "the account $user exists but was not made by this script" >&2; exit 1
fi
if ss -ltnH "sport = :$port or sport = :8181" | grep -q . && ! systemctl is-active -q bwha-lab-agent; then
  echo "port $port or 8181 is already in use" >&2; exit 1
fi

wanted='podman crun passt slirp4netns uidmap sqlite3 ca-certificates'
missing=$(for p in $wanted; do dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q 'ok installed' || echo "$p"; done)
install -d -m 755 "$etc" "$lib"
touch "$etc/installed-by-lab"
if [ -n "$missing" ]; then
  apt-get update -q
  # Remember exactly what this adds, so removal takes away nothing else.
  # A version in brackets marks an upgrade of something that was already here.
  planned=$(apt-get -s install --no-install-recommends $missing | awk '/^Inst / && $3 !~ /^\[/{print $2}')
  # Written before installing: an interrupted run must not lose the record.
  { cat "$etc/installed-by-lab"; printf '%s\n' "$planned"; } | awk 'NF && !seen[$0]++' >"$etc/installed-by-lab.tmp"
  mv "$etc/installed-by-lab.tmp" "$etc/installed-by-lab"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends $missing
fi

id "$user" >/dev/null 2>&1 || useradd --system --create-home --home-dir "$home" --shell /usr/sbin/nologin "$user"
if ! grep -q "^$user:" /etc/subuid 2>/dev/null || ! grep -q "^$user:" /etc/subgid 2>/dev/null; then
  start=$({ cat /etc/subuid /etc/subgid 2>/dev/null || true; } | awk -F: '
    BEGIN { next_id = 700000 }
    $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ { end = $2 + $3; if (end > next_id) next_id = end }
    END { print next_id }')
  end=$((start + 65535))
  grep -q "^$user:" /etc/subuid 2>/dev/null || usermod --add-subuids "$start-$end" "$user"
  grep -q "^$user:" /etc/subgid 2>/dev/null || usermod --add-subgids "$start-$end" "$user"
fi
install -d -m 700 -o "$user" -g "$user" "$home/.config" "$home/.local" "$home/.local/share"

install -m 755 gateway-lab "$lib/gateway-lab"
install -d -m 750 -o root -g "$user" "$etc/secrets"
for file in node.key node.token entry.key recipients lite.env; do
  install -m 600 -o "$user" -g "$user" "$file" "$etc/secrets/$file"
done

yield=''
[ "${YIELD:-}" != 1 ] || yield=' -yield'
cat >/etc/systemd/system/bwha-lab-agent.service <<UNIT
[Unit]
Description=bitwarden-lite-ha lab node (synthetic data only)
After=network-online.target
Wants=network-online.target

[Service]
User=$user
# Decrypted data only ever lives in this directory, which is in memory.
RuntimeDirectory=bwha-lab
RuntimeDirectoryMode=0700
Environment=HOME=$home XDG_CONFIG_HOME=$home/.config XDG_DATA_HOME=$home/.local/share XDG_RUNTIME_DIR=/run/bwha-lab TMPDIR=/run/bwha-lab
ExecStart=$lib/gateway-lab agent -edge $EDGE_URL -token $etc/secrets/node.token -identity $etc/secrets/node.key \\
  -recipients $etc/secrets/recipients -entry-key $etc/secrets/entry.key -env-file $etc/secrets/lite.env \\
  -config /run/bwha-lab/node -name bwha-lab-lite -engine podman -image $LITE_IMAGE \\
  -upstream http://127.0.0.1:8181 -listen 127.0.0.1:$port$yield
# A stop signals the agent alone. It lets running requests finish (40 s at
# most), hands the cluster over and stops Lite itself. Whatever is left in
# the service's group once the agent is gone, also after a crash, is killed.
KillMode=mixed
KillSignal=SIGTERM
TimeoutStopSec=100
Restart=always
RestartSec=5
MemoryMax=${MEMORY_MAX:-800M}
MemorySwapMax=${MEMORY_SWAP_MAX:-infinity}
OOMScoreAdjust=500
CPUWeight=50

[Install]
WantedBy=multi-user.target
UNIT
# Writing over an existing file keeps its old mode.
chmod 644 /etc/systemd/system/bwha-lab-agent.service

if [ -z "${NO_TUNNEL:-}" ]; then
  install -m 755 cloudflared "$lib/cloudflared"
  install -m 600 -o "$user" -g "$user" tunnel.json "$etc/secrets/tunnel.json"
  cat >"$etc/tunnel.yml" <<YML
tunnel: $TUNNEL_ID
credentials-file: $etc/secrets/tunnel.json
no-autoupdate: true
ingress:
  - hostname: $TUNNEL_HOST
    service: http://127.0.0.1:$port
    originRequest:
      httpHostHeader: ${ENTRY_HOST:-$TUNNEL_HOST}
  - service: http_status:404
YML
  chown root:"$user" "$etc/tunnel.yml"
  chmod 640 "$etc/tunnel.yml"
  cat >/etc/systemd/system/bwha-lab-tunnel.service <<UNIT
[Unit]
Description=bitwarden-lite-ha lab tunnel
After=network-online.target
Wants=network-online.target

[Service]
User=$user
ExecStart=$lib/cloudflared --config $etc/tunnel.yml tunnel run
Restart=always
RestartSec=5
MemoryMax=120M
MemorySwapMax=120M
OOMScoreAdjust=500
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 /etc/systemd/system/bwha-lab-tunnel.service
fi

# Pull ahead of time, so the first takeover does not wait for a download. The
# first start with this user mapping also copies the image layers, which takes
# up to half a minute, so do that now too.
scratch=$(runuser -u "$user" -- mktemp -d)
# Rootless Podman leaves a process behind that holds its namespaces. The file
# with its PID belongs to the lab user, so that user sends the signal.
cleanup() {
  [ -n "${scratch:-}" ] || return 0
  # Read as that user too, and only a little: the file could be anything.
  pid=$(runuser -u "$user" -- head -c 16 "$scratch/libpod/tmp/pause.pid" 2>/dev/null </dev/null || true)
  case "$pid" in ''|0|1|*[!0-9]*) ;; *) runuser -u "$user" -- kill -- "$pid" 2>/dev/null || true ;; esac
  rm -rf "$scratch"; scratch=''
}
trap cleanup EXIT
as_user() {
  (cd / && runuser -u "$user" -- env -i PATH="$PATH" HOME="$home" \
    XDG_CONFIG_HOME="$home/.config" XDG_DATA_HOME="$home/.local/share" XDG_RUNTIME_DIR="$scratch" "$@")
}
as_user podman pull -q "$LITE_IMAGE"
as_user podman run --rm --userns keep-id --cgroups disabled --network none --entrypoint /bin/true "$LITE_IMAGE"
cleanup
systemctl daemon-reload
systemctl enable -q bwha-lab-agent
systemctl restart bwha-lab-agent
if [ -z "${NO_TUNNEL:-}" ]; then
  systemctl enable -q bwha-lab-tunnel
  systemctl restart bwha-lab-tunnel
fi
echo "node $NODE installed"
