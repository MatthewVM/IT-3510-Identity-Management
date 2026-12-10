#!/usr/bin/env bash
# prepare-vm.sh - turn a fresh (or cloned) Ubuntu Server VM into a linux-idm lab machine.
#
#   sudo ./lab/prepare-vm.sh idm        # identity server   -> <net>.10
#   sudo ./lab/prepare-vm.sh web01      # client, group web -> <net>.11
#   sudo ./lab/prepare-vm.sh db01       # client, group db  -> <net>.12
#   sudo ./lab/prepare-vm.sh app01 13   # any other name: give the last IP octet
#
# What it does: gives the VM a unique identity (machine-id, SSH host keys - clones
# share these otherwise), sets the hostname, switches the network from DHCP to a
# static address on the same VMware NAT subnet, and writes /etc/hosts entries so
# the lab machines find each other (idm.example.internal etc.). Reboot afterwards.
#
# Options (environment): LAB_NET=192.168.80  override the subnet (first 3 octets)
#                        LAB_DOMAIN=example.internal   DRY_RUN=1  print, change nothing
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
[[ $# -ge 1 ]] || { sed -n '2,15p' "$0"; exit 1; }
NAME=$1
DOMAIN=${LAB_DOMAIN:-example.internal}
declare -A OCTET=([idm]=10 [web01]=11 [db01]=12)
[[ "$NAME" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || die "invalid hostname: $NAME"
LAST=${2:-${OCTET[$NAME]:-}}
[[ -n "$LAST" ]] || die "unknown lab host '$NAME'; pass the last IP octet, e.g.: $0 $NAME 13"
[[ "$LAST" =~ ^[0-9]+$ && $LAST -ge 3 && $LAST -le 127 ]] \
  || die "last octet must be 3-127 (VMware uses .1/.2 and hands out .128+ by DHCP)"
[[ ${DRY_RUN:-0} == 1 || $EUID -eq 0 ]] || die "run with sudo"

# ---------------------------------------------------------------- detect network
IFACE=$(ip -o -4 route show default | awk '{print $5; exit}')
GW=$(ip -o -4 route show default | awk '{print $3; exit}')
[[ -n "$IFACE" && -n "$GW" ]] || die "no default route - is the VM's network adapter connected (NAT)?"
PREFIX=$(ip -o -4 addr show dev "$IFACE" | awk '{split($4,a,"/"); print a[2]; exit}')
NET=${LAB_NET:-${GW%.*}}
IP="$NET.$LAST"
[[ ${PREFIX:-24} == 24 ]] || echo "note: interface prefix is /$PREFIX; using it as-is"

echo "Lab machine : $NAME ($NAME.$DOMAIN)"
echo "Interface   : $IFACE"
echo "Address     : $IP/${PREFIX:-24}  gateway+DNS $GW"
echo "Lab hosts   : idm=$NET.10  web01=$NET.11  db01=$NET.12"
if [[ ${DRY_RUN:-0} == 1 ]]; then echo "(dry run - nothing changed)"; exit 0; fi

# ---------------------------------------------------------------- make sure guest tools are there
if ! dpkg -s open-vm-tools >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq open-vm-tools >/dev/null || echo "warning: could not install open-vm-tools"
fi

# ---------------------------------------------------------------- unique identity (matters for clones)
MARKER=/etc/idm-lab-host
if [[ "$(cat $MARKER 2>/dev/null)" != "$NAME" ]]; then
  echo "==> Generating new machine-id and SSH host keys"
  rm -f /etc/machine-id /var/lib/dbus/machine-id
  systemd-machine-id-setup >/dev/null
  [[ -d /var/lib/dbus ]] && ln -sf /etc/machine-id /var/lib/dbus/machine-id
  rm -f /etc/ssh/ssh_host_*
  ssh-keygen -A >/dev/null
  echo "$NAME" > $MARKER
fi

# ---------------------------------------------------------------- hostname + /etc/hosts
echo "==> Setting hostname to $NAME"
hostnamectl set-hostname "$NAME"
sed -i "s/^127\.0\.1\.1.*/127.0.1.1 $NAME.$DOMAIN $NAME/" /etc/hosts
grep -q '^127\.0\.1\.1' /etc/hosts || echo "127.0.1.1 $NAME.$DOMAIN $NAME" >> /etc/hosts
sed -i '/# BEGIN idm-lab/,/# END idm-lab/d' /etc/hosts
cat >> /etc/hosts <<EOF
# BEGIN idm-lab
$NET.10 idm.$DOMAIN idm
$NET.11 web01.$DOMAIN web01
$NET.12 db01.$DOMAIN db01
# END idm-lab
EOF
if [[ -z "${OCTET[$NAME]:-}" ]]; then
  sed -i "/# END idm-lab/i $IP $NAME.$DOMAIN $NAME" /etc/hosts
fi

# ---------------------------------------------------------------- static IP via netplan
echo "==> Writing static network config"
mkdir -p /etc/cloud/cloud.cfg.d
echo "network: {config: disabled}" > /etc/cloud/cloud.cfg.d/99-idm-lab-network.cfg
for f in /etc/netplan/*.yaml; do
  [[ -e "$f" && "$f" != /etc/netplan/01-idm-lab.yaml ]] && mv "$f" "$f.disabled-by-idm-lab"
done
cat > /etc/netplan/01-idm-lab.yaml <<EOF
# Written by linux-idm lab/prepare-vm.sh
network:
  version: 2
  ethernets:
    $IFACE:
      dhcp4: false
      addresses: [$IP/${PREFIX:-24}]
      routes:
        - to: default
          via: $GW
      nameservers:
        addresses: [$GW]
EOF
chmod 600 /etc/netplan/01-idm-lab.yaml
netplan generate || die "netplan rejected the config (see /etc/netplan/01-idm-lab.yaml)"

cat <<EOF

Done. Reboot now:   sudo reboot
After the reboot this VM is $NAME at $IP  (ssh $(logname 2>/dev/null || echo "$SUDO_USER")@$IP)
EOF
