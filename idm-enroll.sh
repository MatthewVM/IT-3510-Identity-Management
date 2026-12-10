#!/usr/bin/env bash
# idm-enroll.sh - join this Linux host to the central identity server.
#
#   sudo ./idm-enroll.sh web01.enroll          # bundle produced by 'idm host add'
#   sudo ./idm-enroll.sh --uninstall           # leave (restores local-only logins)
#
# Configures SSSD so directory users can log in (password or SSH key), get a home
# directory on first login, use sudo per central rules, and are subject to the
# central lockout / expiry / host-access policy. Local accounts keep working.
# Supported: Debian/Ubuntu (tested), RHEL/Rocky/Alma/Fedora (authselect).
set -euo pipefail

die()  { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
[[ $EUID -eq 0 ]] || die "run as root"
[[ $# -eq 1 ]] || { sed -n '2,11p' "$0"; exit 1; }

. /etc/os-release
case " ${ID} ${ID_LIKE:-} " in
  *" debian "*|*" ubuntu "*) FAMILY=debian ;;
  *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel ;;
  *) die "unsupported distribution: $ID" ;;
esac

have_systemd() { [[ -d /run/systemd/system ]]; }
restart() {  # restart a service if an init system manages it
  if have_systemd; then systemctl enable --now "$1" >/dev/null 2>&1; systemctl restart "$1"
  else service "$1" restart >/dev/null 2>&1 || true; fi
}

# ------------------------------------------------------------------ uninstall
if [[ "$1" == "--uninstall" ]]; then
  info "Removing identity-server integration"
  if have_systemd; then systemctl disable --now sssd >/dev/null 2>&1 || true; else service sssd stop >/dev/null 2>&1 || true; fi
  rm -f /etc/sssd/sssd.conf /etc/sssd/pki/idm-ca.crt /etc/ssh/sshd_config.d/10-idm.conf
  if [[ $FAMILY == debian ]]; then
    pam-auth-update --package --remove sss mkhomedir >/dev/null 2>&1 || true
    sed -i -E '/^(passwd|group|shadow|sudoers|netgroup|services):/ s/[[:space:]]+sss\b//' /etc/nsswitch.conf
  else
    authselect select local --force >/dev/null 2>&1 || authselect select minimal --force
  fi
  restart ssh 2>/dev/null || restart sshd 2>/dev/null || true
  info "Done. Directory users can no longer log in here (home directories were left in place)."
  exit 0
fi

# ------------------------------------------------------------------ read bundle
BUNDLE="$1"
[[ -r "$BUNDLE" ]] || die "cannot read $BUNDLE"
get() {  # parse KEY='value' without executing the file
  local v; v=$(sed -n "s/^$1='\([^']*\)'\$/\1/p" "$BUNDLE" | head -1)
  [[ -n "$v" ]] || die "bundle is missing $1"
  printf '%s' "$v"
}
DOMAIN=$(get IDM_DOMAIN); URI=$(get IDM_URI); BASE=$(get IDM_BASE)
HOST=$(get IDM_HOST); HOSTGROUP=$(get IDM_HOSTGROUP)
BIND_DN=$(get IDM_BIND_DN); BIND_PW=$(get IDM_BIND_PW); CA_B64=$(get IDM_CA_B64)
SERVER=${URI#ldaps://}; SERVER=${SERVER%%[:/]*}

if [[ "$(hostname -s)" != "$HOST" ]]; then
  echo "warning: this bundle is for '$HOST' but this machine is '$(hostname -s)'." >&2
  echo "         Host-specific sudo rules match on the real hostname." >&2
fi

# ------------------------------------------------------------------ packages
info "Installing SSSD"
if [[ $FAMILY == debian ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq sssd-ldap sssd-tools libnss-sss libpam-sss libsss-sudo ldap-utils >/dev/null
else
  dnf install -y -q sssd sssd-ldap sssd-tools oddjob-mkhomedir authselect openldap-clients >/dev/null
fi

# ------------------------------------------------------------------ CA + connectivity check
install -d -m 0755 /etc/sssd
# The CA must live under /etc/sssd/pki: Ubuntu's AppArmor profile for sssd only lets it
# read certificates there.
[[ -d /etc/sssd/pki ]] || install -d -m 0711 /etc/sssd/pki
printf '%s' "$CA_B64" | base64 -d > /etc/sssd/pki/idm-ca.crt
chmod 644 /etc/sssd/pki/idm-ca.crt

info "Checking connection to $URI"
if ! LDAPTLS_CACERT=/etc/sssd/pki/idm-ca.crt LDAPTLS_REQCERT=demand \
     ldapwhoami -x -H "$URI" -D "$BIND_DN" -y <(printf '%s' "$BIND_PW") >/dev/null 2>/tmp/idm-enroll.err; then
  cat /tmp/idm-enroll.err >&2
  die "cannot bind to $URI as $BIND_DN. Check that $SERVER resolves to the identity server, port 636 is reachable, and the bundle is current."
fi

# ------------------------------------------------------------------ sssd.conf
info "Writing /etc/sssd/sssd.conf"
umask 077
cat > /etc/sssd/sssd.conf <<EOF
# Managed by idm-enroll.sh - host '$HOST', hostgroup '$HOSTGROUP'
[sssd]
config_file_version = 2
services = nss, pam, ssh, sudo
domains = $DOMAIN

[nss]
filter_users = root
filter_groups = root

[pam]
# cached credentials allow logins while the server is unreachable, for at most 3 days
offline_credentials_expiration = 3

[domain/$DOMAIN]
id_provider = ldap
auth_provider = ldap
chpass_provider = ldap
access_provider = ldap
sudo_provider = ldap

ldap_uri = $URI
ldap_search_base = $BASE
ldap_user_search_base = ou=people,$BASE
ldap_group_search_base = ou=groups,$BASE
ldap_sudo_search_base = ou=sudoers,$BASE
ldap_schema = rfc2307bis
ldap_group_member = member

ldap_default_bind_dn = $BIND_DN
ldap_default_authtok_type = password
ldap_default_authtok = $BIND_PW
ldap_tls_reqcert = demand
ldap_tls_cacert = /etc/sssd/pki/idm-ca.crt

# Central access policy: members of 'admins' or 'access-$HOSTGROUP' may log in,
# and only if the account is not locked (ppolicy) and not expired (shadowExpire).
ldap_access_order = filter, ppolicy, expire
ldap_access_filter = (|(memberOf=cn=admins,ou=groups,$BASE)(memberOf=cn=access-$HOSTGROUP,ou=groups,$BASE))
ldap_pwdlockout_dn = cn=default,ou=policies,$BASE
ldap_account_expire_policy = shadow
ldap_pwd_policy = none

ldap_user_ssh_public_key = sshPublicKey
cache_credentials = true
enumerate = false
min_id = 10000
entry_cache_timeout = 300
ldap_sudo_smart_refresh_interval = 300
EOF
chmod 600 /etc/sssd/sssd.conf
umask 022

# ------------------------------------------------------------------ NSS / PAM
info "Configuring NSS and PAM"
if [[ $FAMILY == debian ]]; then
  for db in passwd group shadow sudoers; do
    if grep -qE "^$db:" /etc/nsswitch.conf; then
      grep -qE "^$db:.*\bsss\b" /etc/nsswitch.conf || sed -i -E "s/^($db:.*)$/\1 sss/" /etc/nsswitch.conf
    else
      echo "$db: files sss" >> /etc/nsswitch.conf
    fi
  done
  pam-auth-update --package --enable sss mkhomedir >/dev/null
else
  authselect select sssd with-mkhomedir with-sudo --force >/dev/null
  restart oddjobd
fi

# ------------------------------------------------------------------ SSH keys from the directory
if [[ -d /etc/ssh/sshd_config.d ]] && command -v sshd >/dev/null; then
  info "Configuring sshd to read SSH keys from the directory"
  cat > /etc/ssh/sshd_config.d/10-idm.conf <<'EOF'
# Managed by idm-enroll.sh: look up authorized keys in the central directory via SSSD
AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys
AuthorizedKeysCommandUser nobody
EOF
  grep -qiE '^\s*Include\s+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config \
    || echo "warning: /etc/ssh/sshd_config does not include sshd_config.d/; add the lines from /etc/ssh/sshd_config.d/10-idm.conf manually" >&2
  install -d -m 0755 /run/sshd   # needed by 'sshd -t' if sshd has never started
  sshd -t || die "sshd configuration test failed"
  restart ssh 2>/dev/null || restart sshd 2>/dev/null || true
fi

# ------------------------------------------------------------------ start
info "Starting SSSD"
sss_cache -E 2>/dev/null || true
if have_systemd; then
  systemctl enable sssd >/dev/null 2>&1; systemctl restart sssd
else
  service sssd restart >/dev/null 2>&1 || true
  sleep 2
  pgrep -x sssd >/dev/null || sssd -D   # no init system (e.g. containers)
fi
sleep 2
pgrep -x sssd >/dev/null || die "sssd failed to start; check: sssctl config-check, journalctl -u sssd"

shred -u "$BUNDLE" 2>/dev/null || rm -f "$BUNDLE"
info "Enrolled $HOST (hostgroup '$HOSTGROUP') with $SERVER. The bundle file has been deleted."
echo "    Test with:  getent passwd <user>   id <user>   sudo -l -U <user>"
