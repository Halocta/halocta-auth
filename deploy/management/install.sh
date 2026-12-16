#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
exec 9>.install.lock
flock -n 9 || { echo "Management installation is already running." >&2; exit 1; }
docker compose version >/dev/null
case "$(uname -m)" in x86_64|amd64) ;; *) echo "This package requires Linux x86_64." >&2; exit 1;; esac
if [[ ${1:-} != --apply-first-run ]]; then
  sha256sum --quiet -c SHA256SUMS
  # A restrictive extraction umask can hide the shipped binary and web assets
  # from the non-root service account. Only restore access to checksummed
  # distribution files. Do not touch runtime state, certificates or credentials.
  python3 - <<'PYTHON'
from pathlib import Path
import stat
import sys

changed = False
for record in Path("SHA256SUMS").read_text().splitlines():
    path = Path(record[66:])
    parts = path.parts
    if len(parts) < 2 or parts[0] != "packages":
        continue
    if parts[1] not in ("admin-api", "employee-portal", "ui", "halocta-offline-ca.exe") and not parts[1].startswith("native-runtime-"):
        continue
    for item in [*reversed(path.parents[:-1]), path]:
        mode = item.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise SystemExit("Unexpected symbolic link in packaged application")
        required = 0o5 if stat.S_ISDIR(mode) or item in (Path("packages/admin-api"), Path("packages/employee-portal")) else 0o4
        if mode & required != required:
            item.chmod(stat.S_IMODE(mode) | required | (required << 3))
            changed = True
if changed:
    print("解包权限限制了非特权服务读取程序，已恢复安装包内程序和静态资源的读取权限。", file=sys.stderr)
PYTHON
  docker load -i images.tar.gz
fi
if [[ ! -f .env ]]; then
  project=${COMPOSE_PROJECT_NAME:-halocta-control}
  [[ $project =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { echo "Invalid Compose project name" >&2; exit 1; }
  if [[ -e deployment.json || -e setup.token || -e compose.site.json ]] || docker volume inspect "${project}_database" >/dev/null 2>&1 || [[ -n $(docker ps -aq --filter "label=com.docker.compose.project=$project") ]]; then
    echo "Existing database volume detected. Restore its matching .env before starting." >&2
    exit 1
  fi
  {
    echo "DB_PASSWORD=$(openssl rand -hex 32)"
    echo "PKI_PASSPHRASE=$(openssl rand -hex 40)"
    echo "COMPOSE_PROJECT_NAME=$project"
    if [[ -f light.py && -f external/settings.json ]]; then
      echo "INITIAL_ADMIN_PASSWORD=$(openssl rand -hex 16)"
    else
      echo "HALOCTA_INSTALL_ID=$(openssl rand -hex 32)"
      echo "HALOCTA_FIRST_RUN=pending"
    fi
    if [[ ${HALOCTA_HOST_SERVICES:-} == manual ]]; then echo "HALOCTA_MANUAL=1"; fi
  } > .env.new
  mv .env.new .env
fi
if [[ -f light.py ]] && ! grep -q "^HALOCTA_FIRST_RUN=" .env; then python3 light.py prepare; fi
if grep -qx 'HALOCTA_FIRST_RUN=pending' .env && [[ -f deployment.json ]]; then
  # The non-systemd installer inherits the original shell's environment.
  # Use the settings submitted to the wizard, including on a resumed run.
  unset HALOCTA_PUBLIC_HOST HALOCTA_URL_HOST WEB_PORT WEB_BIND SSO_PUBLIC_ORIGIN SSO_PORT SSO_BIND
  python3 first-run.py apply-domains
fi
address=$(python3 configure-host.py)
read -r host san url_host port probe <<<"$address"
if [[ ! -d tls ]]; then
  tls_stage=$(mktemp -d .tls.XXXXXX)
  openssl req -new -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 -subj '/CN=Halocta Auth Management CA' -keyout "$tls_stage/ca.key" -out "$tls_stage/ca.crt" -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
  # A DNS name can exceed OpenSSL's 64-byte common-name limit. SAN carries the full name.
  common_name=$host
  if (( ${#host} > 64 )); then common_name="Halocta Auth Management"; fi
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$common_name" -keyout "$tls_stage/server.key" -out "$tls_stage/server.csr" 2>/dev/null
  openssl x509 -req -in "$tls_stage/server.csr" -CA "$tls_stage/ca.crt" -CAkey "$tls_stage/ca.key" -CAcreateserial -days 365 -sha256 -out "$tls_stage/server.crt" -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' "subjectAltName=$san") 2>/dev/null
  chmod 644 "$tls_stage/ca.crt" "$tls_stage/server.crt"
  if grep -qx 'HALOCTA_FIRST_RUN=pending' .env; then
    # Reissue a leaf only while all installer-created TLS files are unchanged.
    cat "$tls_stage"/{server.crt,ca.crt,ca.key,server.key} | sha256sum | cut -d' ' -f1 > "$tls_stage/.setup-certificate"
  fi
  mv "$tls_stage" tls
fi
mkdir -p packages
install -m 644 tls/ca.crt packages/management.crt
if grep -qx 'HALOCTA_FIRST_RUN=pending' .env && [[ ${1:-} != --apply-first-run ]]; then
  python3 first-run.py start
  if [[ ! -f deployment.json ]]; then
    curl --noproxy '*' --retry 15 --retry-connrefused --retry-delay 1 --max-time 3 --fail --silent --show-error --cacert tls/ca.crt --connect-to "$url_host:$port:$probe:$port" "https://$url_host:$port/v1/setup/status" >/dev/null
  fi
  printf '初始化页面 https://%s:%s/ · 安装令牌请在部署主机读取 %s/setup.token\n' "$url_host" "$port" "$PWD"
  exit 0
fi
if grep -q '^HALOCTA_FIRST_RUN=' .env; then
  [[ -f deployment.json ]] || { echo "Restore deployment.json from backup" >&2; exit 1; }
  python3 first-run.py provision
else
  if [[ -f light.py ]]; then
    python3 light.py dependencies
    db(){ python3 light.py psql -Xq -v ON_ERROR_STOP=1 "$@"; }
  else
    docker compose up -d --wait postgres
    db(){ docker compose exec -T postgres psql -Xq -v ON_ERROR_STOP=1 -U postgres -d halocta "$@"; }
  fi
  # Apply the same migrations on empty and existing databases. A failed key
  # check must roll back the entire installation transaction.
  verifier=$(python3 api-role-verifier.py)
  {
    cat schema.sql node-software.sql sso-node-grants.sql
    printf '%s\n' "$verifier"
    cat api-role.sql protect-storage.sql
    echo "SELECT to_regclass('public.employee_portal_ad_directory') IS NOT NULL AS has_directory \gset"
    echo '\if :has_directory'
    cat ad-directory.sql
    echo '\endif'
  } | db -1
fi
docker compose run --rm --no-deps backup-init
docker compose up -d --wait api web
curl --noproxy '*' --fail --silent --show-error --cacert tls/ca.crt --connect-to "$url_host:$port:$probe:$port" "https://$url_host:$port/v1/healthz"
if grep -qx 'HALOCTA_FIRST_RUN=pending' .env; then python3 first-run.py complete; fi
if ! grep -qx 'HALOCTA_MANUAL=1' .env && [[ ${HALOCTA_HOST_SERVICES:-systemd} != manual && -d /run/systemd/system ]] && command -v systemctl >/dev/null; then
  ./enable-host-services.sh
else
  python3 host-services.py --sso-only
  echo "Schedule host-services.py --sso-only to apply later SSO changes on a host without systemd."
fi
printf '\n管理入口 https://%s:%s/\n' "$url_host" "$port"
