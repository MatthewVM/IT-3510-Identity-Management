#!/usr/bin/env bash
# setup-server.sh - bootstrap the central identity server (OpenLDAP) on Debian/Ubuntu.
#
#   sudo ./setup-server.sh --domain example.internal [--fqdn idm.example.internal]
#                          [--org "Example Inc"] [--san alt.name] [--force]
#
# Creates: TLS CA + server certificate, a fresh slapd configuration, the directory
# tree (people, groups, hosts, sudoers, policies), password/lockout policies, the
# 'admins' group with a sudo rule, and installs the `idm` admin tool.
set -euo pipefail

DOMAIN="" FQDN="" ORG="" FORCE=0
EXTRA_SANS=()
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die()  { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --fqdn)   FQDN="$2"; shift 2 ;;
    --org)    ORG="$2"; shift 2 ;;
    --san)    EXTRA_SANS+=("$2"); shift 2 ;;
    --force)  FORCE=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run as root"
[[ -n "$DOMAIN" ]] || die "--domain is required (e.g. --domain example.internal)"
[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
  || die "domain must look like example.internal (lowercase, at least two labels)"
FQDN="${FQDN:-idm.$DOMAIN}"
ORG="${ORG:-$DOMAIN}"
BASE="dc=${DOMAIN//./,dc=}"
DC1="${DOMAIN%%.*}"
PEER="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth"

IDM_ETC=/etc/idm
PKI=$IDM_ETC/pki                 # CA (incl. private key) - slapd never reads this
# Everything slapd itself reads must live under /etc/ldap: Ubuntu's AppArmor profile
# for slapd (/etc/apparmor.d/usr.sbin.slapd) denies access to other directories.
TLS=/etc/ldap/tls
SCHEMA=/etc/ldap/schema/idm
DB_DIR=/var/lib/ldap
CONF_DIR=/etc/ldap/slapd.d

# ---------------------------------------------------------------- packages
info "Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq slapd ldap-utils python3-ldap openssl >/dev/null

# ---------------------------------------------------------------- service helpers
svc() {  # svc start|stop|restart slapd
  if [[ -d /run/systemd/system ]]; then
    if ! systemctl "$1" slapd; then
      echo "---- last slapd log lines ----" >&2
      journalctl -u slapd -n 25 --no-pager >&2 || true
      dmesg 2>/dev/null | grep -i 'apparmor="DENIED".*slapd' | tail -5 >&2 || true
      die "slapd failed to $1 (see log lines above)"
    fi
  else service slapd "$1" >/dev/null 2>&1 || true
       if [[ "$1" != stop ]] && ! pgrep -x slapd >/dev/null; then
         # containers without an init system
         mkdir -p /var/run/slapd && chown openldap:openldap /var/run/slapd
         slapd -h "ldapi:/// ldaps:///" -u openldap -g openldap -F "$CONF_DIR"
       fi
       if [[ "$1" == stop ]]; then pkill -x slapd || true; sleep 1; fi
  fi
}

# ---------------------------------------------------------------- safety check
if [[ -f $IDM_ETC/idm.conf && $FORCE -ne 1 ]]; then
  die "an identity server is already set up here ($IDM_ETC/idm.conf). Use --force to wipe and recreate it."
fi

info "Stopping slapd and resetting its configuration"
svc stop
if [[ -n "$(ls -A $DB_DIR 2>/dev/null)" ]]; then
  bk=/var/backups/idm-pre-setup-$(date +%Y%m%d%H%M%S)
  mkdir -p "$bk"; cp -a $DB_DIR $CONF_DIR "$bk"/ 2>/dev/null || true
  info "Previous slapd data saved to $bk"
fi
rm -rf "${CONF_DIR:?}"/* "${DB_DIR:?}"/*
mkdir -p $PKI $TLS $SCHEMA /var/lib/idm/enroll /var/backups/idm
chmod 700 /var/lib/idm /var/lib/idm/enroll /var/backups/idm

# ---------------------------------------------------------------- TLS
info "Creating certificate authority and server certificate for $FQDN"
if [[ ! -f $PKI/ca.key || $FORCE -eq 1 ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
    -keyout $PKI/ca.key -out $PKI/ca.crt -subj "/O=$ORG/CN=$ORG Identity CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  chmod 600 $PKI/ca.key
fi
SAN="DNS:$FQDN"; for s in "${EXTRA_SANS[@]}"; do
  if [[ "$s" =~ ^[0-9.]+$ || "$s" == *:* ]]; then SAN+=",IP:$s"; else SAN+=",DNS:$s"; fi
done
openssl req -newkey rsa:3072 -nodes -sha256 -keyout $TLS/server.key -out $TLS/server.csr \
  -subj "/O=$ORG/CN=$FQDN" 2>/dev/null
openssl x509 -req -in $TLS/server.csr -CA $PKI/ca.crt -CAkey $PKI/ca.key -CAcreateserial \
  -days 825 -sha256 -out $TLS/server.crt -extfile <(printf '%s\n' \
  "subjectAltName=$SAN" "keyUsage=critical,digitalSignature,keyEncipherment" \
  "extendedKeyUsage=serverAuth" "basicConstraints=critical,CA:FALSE") 2>/dev/null
rm -f $TLS/server.csr
cp $PKI/ca.crt $TLS/ca.crt
chown root:openldap $TLS/server.key; chmod 640 $TLS/server.key
chmod 644 $PKI/ca.crt $TLS/ca.crt $TLS/server.crt

# ---------------------------------------------------------------- schemas
info "Writing schemas"
# RFC2307bis: identical to the stock 'nis' schema except posixGroup is AUXILIARY,
# so a group can be groupOfNames (DN members -> memberOf) and posixGroup at once.
python3 - "$SCHEMA/rfc2307bis.ldif" <<'PY'
import re, sys
src = re.sub(r'\n ', '', open('/etc/ldap/schema/nis.ldif').read())   # unfold LDIF
out = []
for line in src.splitlines():
    if line.startswith('dn:'):
        line = 'dn: cn=rfc2307bis,cn=schema,cn=config'
    elif line.startswith('cn:'):
        line = 'cn: rfc2307bis'
    elif "NAME 'posixGroup'" in line:
        line = ("olcObjectClasses: ( 1.3.6.1.1.1.2.2 NAME 'posixGroup' DESC 'Abstraction "
                "of a group of accounts' SUP top AUXILIARY MUST gidNumber MAY ( userPassword "
                "$ memberUid $ description ) )")
    out.append(line)
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
PY

cat > $SCHEMA/openssh-lpk.ldif <<'EOF'
dn: cn=openssh-lpk,cn=schema,cn=config
objectClass: olcSchemaConfig
cn: openssh-lpk
olcAttributeTypes: ( 1.3.6.1.4.1.24552.500.1.1.1.13 NAME 'sshPublicKey' DESC 'OpenSSH public key' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 )
olcObjectClasses: ( 1.3.6.1.4.1.24552.500.1.1.2.0 NAME 'ldapPublicKey' SUP top AUXILIARY DESC 'OpenSSH LPK objectclass' MAY ( sshPublicKey $ uid ) )
EOF

cat > $SCHEMA/sudo.ldif <<'EOF'
dn: cn=sudo,cn=schema,cn=config
objectClass: olcSchemaConfig
cn: sudo
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.1 NAME 'sudoUser' DESC 'User(s) who may run sudo' EQUALITY caseExactIA5Match SUBSTR caseExactIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.2 NAME 'sudoHost' DESC 'Host(s) who may run sudo' EQUALITY caseExactIA5Match SUBSTR caseExactIA5SubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.3 NAME 'sudoCommand' DESC 'Command(s) to be executed by sudo' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.4 NAME 'sudoRunAs' DESC 'User(s) impersonated by sudo (deprecated)' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.5 NAME 'sudoOption' DESC 'Options(s) followed by sudo' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.6 NAME 'sudoRunAsUser' DESC 'User(s) impersonated by sudo' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.7 NAME 'sudoRunAsGroup' DESC 'Group(s) impersonated by sudo' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.8 NAME 'sudoNotBefore' DESC 'Start of time interval for which the entry is valid' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.9 NAME 'sudoNotAfter' DESC 'End of time interval for which the entry is valid' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 )
olcAttributeTypes: ( 1.3.6.1.4.1.15953.9.1.10 NAME 'sudoOrder' DESC 'an integer to order the sudoRole entries' EQUALITY integerMatch ORDERING integerOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 )
olcObjectClasses: ( 1.3.6.1.4.1.15953.9.2.1 NAME 'sudoRole' SUP top STRUCTURAL DESC 'Sudoer Entries' MUST ( cn ) MAY ( sudoUser $ sudoHost $ sudoCommand $ sudoRunAs $ sudoRunAsUser $ sudoRunAsGroup $ sudoOption $ sudoOrder $ sudoNotBefore $ sudoNotAfter $ description ) )
EOF
chmod 644 $SCHEMA/*.ldif

# ---------------------------------------------------------------- slapd config
info "Building slapd configuration (suffix $BASE)"
CFG=$(mktemp)
cat > "$CFG" <<EOF
dn: cn=config
objectClass: olcGlobal
cn: config
olcArgsFile: /var/run/slapd/slapd.args
olcPidFile: /var/run/slapd/slapd.pid
olcLogLevel: stats
olcTLSCACertificateFile: $TLS/ca.crt
olcTLSCertificateFile: $TLS/server.crt
olcTLSCertificateKeyFile: $TLS/server.key
olcTLSProtocolMin: 3.3
olcSecurity: simple_bind=128

dn: cn=module{0},cn=config
objectClass: olcModuleList
cn: module{0}
olcModulePath: /usr/lib/ldap
olcModuleLoad: back_mdb
olcModuleLoad: memberof
olcModuleLoad: refint
olcModuleLoad: ppolicy
olcModuleLoad: argon2

dn: cn=schema,cn=config
objectClass: olcSchemaConfig
cn: schema

include: file:///etc/ldap/schema/core.ldif

include: file:///etc/ldap/schema/cosine.ldif

include: file:///etc/ldap/schema/inetorgperson.ldif

include: file://$SCHEMA/rfc2307bis.ldif

include: file://$SCHEMA/openssh-lpk.ldif

include: file://$SCHEMA/sudo.ldif

dn: olcDatabase={-1}frontend,cn=config
objectClass: olcDatabaseConfig
objectClass: olcFrontendConfig
olcDatabase: {-1}frontend
olcPasswordHash: {ARGON2}
olcSizeLimit: 2000
olcAccess: {0}to * by dn.exact=$PEER manage by * break
olcAccess: {1}to dn.exact="" by * read
olcAccess: {2}to dn.base="cn=Subschema" by * read

dn: olcDatabase={0}config,cn=config
objectClass: olcDatabaseConfig
olcDatabase: {0}config
olcAccess: {0}to * by dn.exact=$PEER manage by * none

dn: olcDatabase={1}mdb,cn=config
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: {1}mdb
olcDbDirectory: $DB_DIR
olcSuffix: $BASE
olcRootDN: cn=admin,$BASE
olcDbMaxSize: 2147483648
olcDbIndex: objectClass eq
olcDbIndex: uid,cn eq,sub
olcDbIndex: uidNumber,gidNumber eq
olcDbIndex: member,memberOf,memberUid eq
olcDbIndex: sudoUser,sudoHost eq,sub
olcDbIndex: entryUUID,entryCSN eq
olcAccess: {0}to * by dn.exact=$PEER manage by * break
olcAccess: {1}to attrs=userPassword by self =wx by anonymous auth by * none
olcAccess: {2}to dn.subtree="ou=hosts,$BASE" by self read by * none
olcAccess: {3}to dn.subtree="ou=sudoers,$BASE" by dn.subtree="ou=hosts,$BASE" read by * none
olcAccess: {4}to * by users read by * none

dn: olcOverlay={0}memberof,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcMemberOf
olcOverlay: {0}memberof
olcMemberOfRefInt: TRUE
olcMemberOfDangling: ignore
olcMemberOfGroupOC: groupOfNames
olcMemberOfMemberAD: member
olcMemberOfMemberOfAD: memberOf

dn: olcOverlay={1}refint,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcRefintConfig
olcOverlay: {1}refint
olcRefintAttribute: member
olcRefintNothing: cn=nobody,$BASE

dn: olcOverlay={2}ppolicy,olcDatabase={1}mdb,cn=config
objectClass: olcOverlayConfig
objectClass: olcPPolicyConfig
olcOverlay: {2}ppolicy
olcPPolicyDefault: cn=default,ou=policies,$BASE
olcPPolicyHashCleartext: TRUE
olcPPolicyUseLockout: FALSE
EOF
slapadd -n0 -F $CONF_DIR -l "$CFG" >/dev/null
rm -f "$CFG"
chown -R openldap:openldap $CONF_DIR $DB_DIR

# Listen only on TLS (636) and the local root-only socket.
sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES="ldapi:/// ldaps:///"|' /etc/default/slapd
info "Starting slapd"
svc start
for _ in $(seq 30); do ldapwhoami -Q -Y EXTERNAL -H ldapi:/// >/dev/null 2>&1 && break; sleep 1; done
ldapwhoami -Q -Y EXTERNAL -H ldapi:/// >/dev/null || die "slapd did not start; see: journalctl -u slapd"

# ---------------------------------------------------------------- directory data
info "Loading directory tree, policies, default groups and sudo rule"
ldapadd -Q -Y EXTERNAL -H ldapi:/// >/dev/null <<EOF
dn: $BASE
objectClass: dcObject
objectClass: organization
dc: $DC1
o: $ORG

dn: ou=people,$BASE
objectClass: organizationalUnit
ou: people

dn: ou=groups,$BASE
objectClass: organizationalUnit
ou: groups

dn: ou=hosts,$BASE
objectClass: organizationalUnit
ou: hosts

dn: ou=sudoers,$BASE
objectClass: organizationalUnit
ou: sudoers

dn: ou=policies,$BASE
objectClass: organizationalUnit
ou: policies

dn: cn=default,ou=policies,$BASE
objectClass: device
objectClass: pwdPolicy
cn: default
description: Password and lockout policy for people
pwdAttribute: userPassword
pwdMinLength: 12
pwdCheckQuality: 2
pwdInHistory: 5
pwdMinAge: 0
pwdMaxAge: 7776000
pwdExpireWarning: 1209600
pwdGraceAuthnLimit: 3
pwdLockout: TRUE
pwdMaxFailure: 5
pwdFailureCountInterval: 900
pwdLockoutDuration: 900
pwdMustChange: TRUE
pwdAllowUserChange: TRUE
pwdSafeModify: FALSE

dn: cn=hosts,ou=policies,$BASE
objectClass: device
objectClass: pwdPolicy
cn: hosts
description: Policy for machine accounts (long random secrets, no expiry/lockout)
pwdAttribute: userPassword
pwdMinLength: 24
pwdCheckQuality: 2
pwdMaxAge: 0
pwdLockout: FALSE
pwdMustChange: FALSE
pwdAllowUserChange: FALSE

dn: cn=idm-users,ou=groups,$BASE
objectClass: groupOfNames
objectClass: posixGroup
cn: idm-users
gidNumber: 10000
description: Primary group of all directory users
member: cn=nobody,$BASE

dn: cn=admins,ou=groups,$BASE
objectClass: groupOfNames
objectClass: posixGroup
cn: admins
gidNumber: 10001
description: Full administrators: may log in to every host and use sudo
member: cn=nobody,$BASE

dn: cn=admins-all,ou=sudoers,$BASE
objectClass: sudoRole
cn: admins-all
description: admins may run any command on any host
sudoUser: %admins
sudoHost: ALL
sudoCommand: ALL
sudoRunAsUser: ALL
sudoRunAsGroup: ALL
sudoOrder: 10
EOF

# ---------------------------------------------------------------- local config + tool
cat > $IDM_ETC/idm.conf <<EOF
[idm]
domain = $DOMAIN
base = $BASE
fqdn = $FQDN
uri = ldaps://$FQDN
local_uri = ldapi:///
ca_cert = $PKI/ca.crt
uid_min = 10000
gid_min = 10002
primary_group = idm-users
default_shell = /bin/bash
enroll_dir = /var/lib/idm/enroll
backup_dir = /var/backups/idm
EOF
chmod 644 $IDM_ETC/idm.conf

# Let ldapsearch & friends on this box trust the server certificate.
grep -q '^TLS_CACERT' /etc/ldap/ldap.conf 2>/dev/null \
  && sed -i "s|^TLS_CACERT.*|TLS_CACERT $PKI/ca.crt|" /etc/ldap/ldap.conf \
  || echo "TLS_CACERT $PKI/ca.crt" >> /etc/ldap/ldap.conf

install -m 0755 "$HERE/idm" /usr/local/sbin/idm
mkdir -p /usr/local/share/idm
install -m 0755 "$HERE/../client/idm-enroll.sh" /usr/local/share/idm/idm-enroll.sh 2>/dev/null || true

info "Done."
cat <<EOF

  Identity server ready
    Base DN   : $BASE
    URI       : ldaps://$FQDN  (port 636/tcp - open it to your internal network only)
    CA cert   : $PKI/ca.crt
    Admin tool: idm   (run as root on this server; try 'idm --help')

  Next steps
    idm user add alice --first Alice --last Smith --groups admins
    idm host add web01 --hostgroup web      # writes an enrollment bundle
    # copy the bundle + client/idm-enroll.sh to web01 and run it there as root

  Make sure clients resolve $FQDN to this server (DNS or /etc/hosts).
EOF
