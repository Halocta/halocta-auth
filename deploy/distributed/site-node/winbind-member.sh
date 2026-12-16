#!/bin/sh
set -eu
# These values become single SMB configuration fields.
LC_ALL=C
export LC_ALL
for value in "${HALOCTA_WINBIND_DOMAIN:?set the AD NetBIOS domain}" "${HALOCTA_WINBIND_REALM:?set the AD DNS realm}" "${HALOCTA_WINBIND_MACHINE:?set a unique machine name}"; do
    case "$value" in
        *[!a-zA-Z0-9_.-]*) echo "Invalid Samba domain, realm or machine name" >&2; exit 2 ;;
    esac
done
if [ "${#HALOCTA_WINBIND_MACHINE}" -gt 15 ] || [ "${#HALOCTA_WINBIND_DOMAIN}" -gt 15 ]; then
    echo "NetBIOS names must be at most 15 characters" >&2
    exit 2
fi
marker=/var/lib/samba/private/halocta-joined
if [ "${1:-}" = join ]; then
    [ "$#" = 2 ] || { echo "Usage: winbind-member.sh join DOMAIN_USER" >&2; exit 2; }
    # Never overwrite an existing machine trust on a retry.
    if ! net ads testjoin >/dev/null 2>&1; then
        if [ -f "$marker" ]; then
            echo "Existing machine trust failed verification; check domain connectivity and account status" >&2
            exit 1
        fi
        net ads join --no-dns-updates -U "$2"
    fi
    net ads testjoin
    touch "$marker"
    for i in 1 2 3 4 5; do
        if wbinfo -t; then exit 0; fi
        sleep 2
    done
    exit 1
fi
umask 077
mkdir -p /etc/samba /var/lib/samba/private /var/log/samba /run/samba
cat >/etc/samba/smb.conf <<CONF
[global]
security = ADS
workgroup = $HALOCTA_WINBIND_DOMAIN
realm = $HALOCTA_WINBIND_REALM
netbios name = $HALOCTA_WINBIND_MACHINE
server role = member server
idmap config * : backend = tdb
idmap config * : range = 100000-299999
ntlm auth = mschapv2-and-ntlmv2-only
CONF
# Serve the administrator action while the member is still waiting for enrollment.
manager=${HALOCTA_MEMBER_MANAGER:-/halocta/ad-member}
if [ -x "$manager" ]; then
    socket=/var/lib/samba/winbindd_privileged/halocta-manage.sock
    if [ "${HALOCTA_SERVE_JOIN:-0}" = 1 ]; then
        mkdir -p /run/halocta/member
        chmod 0700 /run/halocta/member
        socket=/run/halocta/member/manage.sock
    fi
    (while :; do "$manager" -socket "$socket" -member-script "$0" || true; sleep 2; done) &
fi
# The enrollment process creates this marker after net ads testjoin passes.
# Reboot and loss of connectivity must never trigger a new domain join.
while [ ! -f "$marker" ]; do sleep 2; done
if [ "${HALOCTA_SERVE_JOIN:-0}" = 1 ]; then
    mkdir -p /run/halocta/member
    chmod 0700 /run/halocta/member
    /halocta/auth-sidecar -serve-ad-join /run/halocta/member/verify.sock &
    broker=$!
    winbindd -F --no-process-group &
    samba=$!
    trap 'kill "$broker" "$samba" 2>/dev/null || true' EXIT
    trap 'exit 0' INT TERM
    while kill -0 "$broker" && kill -0 "$samba"; do sleep 1; done
    exit 1
fi
exec winbindd -F --no-process-group
