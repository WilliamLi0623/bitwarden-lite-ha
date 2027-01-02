#!/usr/bin/env bash
# Runs as root on one lab node and undoes node-install.sh. Packages are removed
# only if node-install.sh added them and nothing else needs them by now.
set -euo pipefail
user=bwha-lab etc=/etc/bwha-lab
[ -e "$etc/installed-by-lab" ] || { echo 'nothing from the lab is installed here'; exit 0; }
for unit in bwha-lab-agent bwha-lab-tunnel; do
  systemctl disable --now -q "$unit" 2>/dev/null || true
  rm -f "/etc/systemd/system/$unit.service"
done
systemctl daemon-reload
if id "$user" >/dev/null 2>&1; then
  # Image layers belong to the user's mapped IDs, so let Podman delete them.
  scratch=$(runuser -u "$user" -- mktemp -d)
  (cd / && runuser -u "$user" -- env -i PATH="$PATH" HOME=/var/lib/bwha-lab \
    XDG_CONFIG_HOME=/var/lib/bwha-lab/.config XDG_DATA_HOME=/var/lib/bwha-lab/.local/share \
    XDG_RUNTIME_DIR="$scratch" podman system reset --force) || true
  rm -rf "$scratch"
  pkill -KILL -u "$user" || true
  sleep 1
  userdel --remove "$user" 2>/dev/null || userdel "$user"
fi
mapfile -t added < <(grep . "$etc/installed-by-lab" || true)
if [ "${#added[@]}" -gt 0 ]; then
  # Would removing them take along something that the lab did not add?
  plan=$(apt-get -s purge "${added[@]}") # on its own, so that a failure stops here
  others=$(awk '/^(Remv|Purg) /{print $2}' <<<"$plan" | grep -vxF -f <(printf '%s\n' "${added[@]}") || true)
  if [ -n "$others" ]; then
    echo "keeping the added packages, because these now need them:" $others
  else
    DEBIAN_FRONTEND=noninteractive apt-get purge -y -q "${added[@]}"
  fi
fi
rm -rf /etc/bwha-lab /usr/local/lib/bwha-lab /var/lib/bwha-lab
echo 'lab node removed'
