#!/usr/bin/env bash
# Disposable SSO cluster state and authenticated TLS Redis. No application
# settings, installed database, or existing network service are required.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
pgbin=$(pg_config --bindir)
image=${REDIS_TEST_IMAGE:-redis:7-alpine}
[[ $(id -u) != 0 ]] || { echo 'Run as a non-root user for initdb.' >&2; exit 1; }
[[ $(docker context inspect --format '{{.Endpoints.docker.Host}}') == unix://* ]] ||
  { echo 'A local Docker socket is required.' >&2; exit 1; }
docker image inspect "$image" >/dev/null
# Do not inherit libpq service definitions, credentials or alternate hosts.
unset "${!PG@}" SSO_LOCAL_DIRECTORY_FILE HALOCTA_SSO_ONLY
export GOPROXY=off
work=$(mktemp -d /tmp/halocta-session.XXXXXXXX)
cleanup() {
  local result=0
  if [[ -s "$work/container.id" ]]; then docker rm -fv "$(cat "$work/container.id")" >/dev/null || result=1; fi
  if [[ -f "$work/db/postmaster.pid" ]]; then
    "$pgbin/pg_ctl" -D "$work/db" -m fast -w stop >/dev/null
  fi
  rm -rf -- "$work"
  return "$result"
}
trap cleanup EXIT

# The socket directory is private, and TCP listeners are disabled.
"$pgbin/initdb" -D "$work/db" -U qa_owner --no-locale -E UTF8 -A trust >/dev/null
"$pgbin/pg_ctl" -D "$work/db" -o "-c listen_addresses='' -k $work" -l "$work/postgres.log" -w start >/dev/null
PGOPTIONS='-c client_min_messages=warning' "$pgbin/psql" -Xq -v ON_ERROR_STOP=1 \
  -h "$work" -U qa_owner -d postgres -1 -f deploy/postgres/schema.sql \
  -f deploy/employee-portal/sso-node-grants.sql -f - <<'SQL'
CREATE ROLE qa_node_a LOGIN IN ROLE halocta_sso_runtime;
CREATE ROLE qa_node_b LOGIN IN ROLE halocta_sso_runtime;
INSERT INTO sso_cluster_trust(singleton,fingerprint) VALUES (true,repeat('a',64));
INSERT INTO sso_node_roles(target,db_role,enabled,key_fingerprint) VALUES
  ('sso/a','qa_node_a',true,repeat('a',64)), ('sso/b','qa_node_b',true,repeat('a',64));
SQL
for node in a b; do
  printf 'host=%s user=qa_node_%s dbname=postgres sslmode=disable\n' "$work" "$node" > "$work/$node.dsn"
done
SSO_TEST_NODE_A_DSN_FILE="$work/a.dsn" SSO_TEST_NODE_B_DSN_FILE="$work/b.dsn" \
  go test -race -v -count=1 -run '^TestCluster(AuthorizationCodeSingleConsumption|SAMLContinuation)$' \
  ./cmd/employee-portal | tee "$work/sso.tests"
grep -q '^--- PASS: TestClusterAuthorizationCodeSingleConsumption ' "$work/sso.tests"
grep -q '^--- PASS: TestClusterSAMLContinuation ' "$work/sso.tests"

# Generate separate trust anchors and an IP-SAN leaf. Keep the CA private
# keys and the cleartext ACL password outside the container.
mkdir "$work/tls"
for name in ca unrelated; do
  openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=Test $name" -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout "$work/$name.key" -out "$work/tls/$name.crt"
done
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj '/CN=Redis fixture' \
  -keyout "$work/tls/server.key" -out "$work/server.csr"
printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/server.ext"
openssl x509 -req -days 1 -in "$work/server.csr" -CA "$work/tls/ca.crt" -CAkey "$work/ca.key" \
  -set_serial 1 -extfile "$work/server.ext" -out "$work/tls/server.crt"
password=$(openssl rand -hex 32)
cat > "$work/tls/redis.conf" <<CONF
port 0
tls-port 6379
tls-cert-file /fixture/server.crt
tls-key-file /fixture/server.key
tls-ca-cert-file /fixture/ca.crt
tls-auth-clients no
save ""
user default off
user qa on #$(printf '%s' "$password" | sha256sum | cut -d ' ' -f 1) +ping +hello +client
CONF
redis=$(docker run --pull=never -d --cidfile "$work/container.id" --read-only --tmpfs /data --cap-drop=ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$work/tls:/fixture:ro" -p 127.0.0.1::6379 --entrypoint redis-server "$image" /fixture/redis.conf)
addr=$(docker port "$redis" 6379/tcp)
[[ $addr =~ ^127\.0\.0\.1:[0-9]+$ ]]
for attempt in {1..20}; do
  if timeout 2 openssl s_client -connect "$addr" -CAfile "$work/tls/ca.crt" \
    -verify_ip 127.0.0.1 -verify_return_error -brief </dev/null 2>/dev/null; then break; fi
  if [[ $attempt == 20 ]]; then echo 'Redis TLS did not become ready.' >&2; exit 1; fi
  sleep 0.2
done
HALOCTA_TEST_REDIS_URL="rediss://qa:$password@$addr" HALOCTA_TEST_REDIS_CA="$work/tls/ca.crt" \
  HALOCTA_TEST_OTHER_CA="$work/tls/unrelated.crt" \
  go test -race -v -count=1 -run '^TestExternalRedis' ./internal/cache | tee "$work/redis.tests"
grep -q '^--- PASS: TestExternalRedisTLS ' "$work/redis.tests"
