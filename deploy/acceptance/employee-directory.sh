#!/usr/bin/env bash
# Offline directory integration. Both slapd and the test binary share only the
# container's own loopback. The only host service exposed is our private PG socket.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
pg=/usr/lib/postgresql/16/bin
image=osixia/openldap:1.5.0
docker_local() { env -i PATH="$PATH" HOME=/nonexistent docker --host unix:///var/run/docker.sock "$@"; }
[[ $(id -u) != 0 && -x "$pg/initdb" ]] || { echo "Requires non-root PostgreSQL 16 tools" >&2; exit 1; }
docker_local image inspect "$image" >/dev/null
work=$(mktemp -d /tmp/halocta-directory.XXXXXXXX)
fixture=$work/fixture
cleanup() {
  if [[ -s "$work/cid" ]]; then
    docker_local rm -f "$(cat "$work/cid")" >/dev/null 2>&1 || true
  fi
  if [[ -f "$work/data/postmaster.pid" ]]; then
    "$pg/pg_ctl" -D "$work/data" -s -m fast stop
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$fixture" "$work/socket"
env GOPROXY=off GONOPROXY=none GOVCS='*:off' CGO_ENABLED=0 go test -mod=readonly -c \
  -tags directoryfixture -o "$fixture/employee.test" ./cmd/employee-portal
cp deploy/acceptance/employee-directory.conf "$fixture/slapd.conf"

# A new trust root for each run. Neither the CA key nor the DB owner's password
# is part of the container mount.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj '/CN=Directory test CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -keyout "$work/ca.key" -out "$fixture/ca.crt"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj '/CN=127.0.0.1' -keyout "$fixture/server.key" -out "$work/server.csr"
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/server.ext"
openssl x509 -req -days 1 -in "$work/server.csr" -CA "$fixture/ca.crt" -CAkey "$work/ca.key" \
  -set_serial 1 -extfile "$work/server.ext" -out "$fixture/server.crt"

openssl rand -hex 32 > "$work/owner"
reader=$(openssl rand -hex 32)
bind=$(openssl rand -hex 32)
employee=$(openssl rand -hex 32)
"$pg/initdb" -U fixture_owner --auth-local=scram-sha-256 --auth-host=reject --pwfile="$work/owner" \
  --no-sync --no-locale --encoding=UTF8 -D "$work/data" >/dev/null
"$pg/pg_ctl" -D "$work/data" -s -l "$work/pg.log" \
  -o "-k $work/socket -p 5432 -c listen_addresses='' -c unix_socket_permissions=0700" start
fixture_sql() {
  env -i PATH="$PATH" PGPASSWORD="$(cat "$work/owner")" PGOPTIONS='-c client_min_messages=warning' \
    FIXTURE_READER="$reader" FIXTURE_BIND="$bind" FIXTURE_CA="$(cat "$fixture/ca.crt")" \
    "$pg/psql" -X -q -v ON_ERROR_STOP=1 -h "$work/socket" -p 5432 -U fixture_owner -d postgres "$@"
}
[[ $(fixture_sql -Atc "SELECT current_setting('data_directory') WHERE current_setting('listen_addresses')=''") == "$work/data" ]]
fixture_sql -f deploy/postgres/schema.sql -f deploy/employee-portal/ad-directory.sql -f - <<'SQL'
\getenv reader FIXTURE_READER
\getenv bind FIXTURE_BIND
\getenv ca FIXTURE_CA
CREATE ROLE fixture_reader LOGIN PASSWORD :'reader';
GRANT SELECT ON public.employee_portal_ad_directory TO fixture_reader;
INSERT INTO identity_sources(name,type,url,base_dn,bind_dn,bind_password,user_filter,ca_cert,group_map)
VALUES ('fixture','ad','ldaps://127.0.0.1:1636','dc=example,dc=test','cn=reader,dc=example,dc=test',
        :'bind','(&(objectClass=user)(sAMAccountName=%s))',:'ca','{"cn=staff,dc=example,dc=test":["employees"]}');
INSERT INTO directory_users(source,principal,username,login_name,disabled,expires_at) VALUES
  ('fixture','S-1-5-21-100-200-300-1002','blocked','blocked',true,NULL),
  ('fixture','S-1-5-21-100-200-300-1003','expired','expired',false,now()-interval '1 day');
SQL

printf 'host=/socket user=fixture_reader password=%s dbname=postgres\n' "$reader" > "$fixture/ad-directory.dsn"
printf '{}\n' > "$fixture/directory.json"
printf '%s' "$employee" > "$fixture/employee-password"
printf '%s' "$bind" > "$fixture/reader-password"
cat > "$fixture/users.ldif" <<LDIF
dn: dc=example,dc=test
objectClass: domain
dc: example

dn: cn=reader,dc=example,dc=test
objectClass: person
cn: reader
sn: reader
userPassword: $bind
LDIF

# The final 32-bit SID component is the RID, little endian.
add_employee() {
  cat >> "$fixture/users.ldif" <<LDIF

dn: cn=$1,dc=example,dc=test
objectClass: user
cn: $1
sn: $1
sAMAccountName: $1
userPrincipalName: $1@example.test
mail: $1@example.test
objectSid:: AQUAAAAAAAUVAAAAZAAAAMgAAAAsAQAA$2
userAccountControl: $3
memberOf: cn=staff,dc=example,dc=test
LDIF
}
add_employee alice    6QMAAA== 512
printf 'userPassword: %s\n' "$employee" >> "$fixture/users.ldif"
add_employee blocked  6gMAAA== 512
add_employee expired  6wMAAA== 512
add_employee inactive 7AMAAA== 514

docker_local run --pull=never --cidfile "$work/cid" --network none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" --ulimit nofile=1024:1024 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 --mount "type=bind,src=$fixture,dst=/fixture,readonly" \
  --mount "type=bind,src=$work/socket,dst=/socket,readonly" --entrypoint /bin/sh \
  -e PORTAL_STATE=/fixture -e PORTAL_TEST_AD_SOURCE=fixture -e PORTAL_TEST_AD_ACCOUNT=alice \
  -i "$image" -eu <<'CONTAINER' | tee "$work/results"
umask 077
mkdir /tmp/directory
slapadd -f /fixture/slapd.conf -l /fixture/users.ldif
uri=ldaps://127.0.0.1:1636
slapd -f /fixture/slapd.conf -h "$uri"
export LDAPTLS_CACERT=/fixture/ca.crt LDAPTLS_REQCERT=demand
attempts=0
until ldapwhoami -x -H "$uri" -D cn=reader,dc=example,dc=test -y /fixture/reader-password 2>/tmp/ldaps.err; do
  attempts=$((attempts+1))
  if [ "$attempts" -ge 20 ]; then cat /tmp/ldaps.err >&2; exit 1; fi
  sleep 0.1
done
/fixture/employee.test -test.v -test.timeout=45s -test.run='^Test(LiveEmployeeDirectory|OfflineEmployeeDirectory)$'
CONTAINER
grep -q '^--- PASS: TestLiveEmployeeDirectory ' "$work/results"
grep -q '^--- PASS: TestOfflineEmployeeDirectory ' "$work/results"
