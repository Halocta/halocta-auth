# Install a separate Redis instance on the Halocta Auth host

[Back to installation](INSTALL.en.md) · [简体中文](REDIS.md)

For a **fresh Halocta Auth v0.1.0-rc.2 installation** on a Linux x86-64 test host. The setup container and management API reach Redis at `cache.test:6379` on an internal Docker network. No Redis port is published to the LAN. The Halocta Auth package does not include a Redis server.

Already have a dedicated Redis service? Skip this single-host example. Both containers need access to the same writable primary. Prepare the hostname or IP in the certificate SAN, TLS port, dedicated username and password, and public CA certificate. See “Prepare Redis” in the packaged `START.en.md` for the ACL example. Setup verifies the server certificate and uses an ACL password. It cannot present a client certificate. Keep existing security requirements in place.

## 1. Prepare a dedicated instance

Follow the [installation guide](INSTALL.en.md) to verify and extract the archive, then enter `halocta-management`. Wait to run `install.sh` until step 3 below. Run each block in Bash from this same directory, in order. Stop and investigate if a step fails. Use a non-root account with access to local Docker Engine, OpenSSL 3 and Compose v2. Choose a test host without another Halocta Auth deployment and with local ports 8443 and 9443 available.

This example pins the Linux AMD64 Redis 7.4.12 image digest used in the lab. If missing, Docker pulls it from upstream. On an offline host, import the same image digest in advance. Review the [Redis license](https://redis.io/legal/licenses/) for your version and check maintenance status and security updates before production use.

The commands create a sibling directory called `halocta-redis` and generate a dedicated lab CA, server certificate and random password. The server configuration stores only a password hash. It accepts TLS connections only, disables the default user and uses a dedicated account for database 0. Use these rules only for a new instance. Do not apply them directly to a running Redis service.

```bash
(
set -euo pipefail
umask 077
test -f install.sh && test -f START.md || exit 1
test ! -e .env
test ! -e compose.override.yaml
test ! -e ../halocta-redis
image=redis@sha256:e4ee3e03ce8f75471f40937a7c6b2b0e500390b6812fcdf5cb32c01295ded446
docker image inspect "$image" >/dev/null 2>&1 || docker pull --platform linux/amd64 "$image"
mkdir ../halocta-redis
cd ../halocta-redis
mkdir server data
printf '%s\n' "$image" > image
printf 'halocta-cache-%s\n' "$(openssl rand -hex 6)" > network
openssl rand -hex 32 > password
hash=$(tr -d '\n' < password | sha256sum | cut -d ' ' -f1)

openssl req -new -x509 -newkey rsa:3072 -nodes -sha256 -days 730 \
  -subj '/CN=Redis lab CA' -keyout ca.key -out server/ca.crt \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=cache.test' \
  -keyout server/server.key -out server.csr
openssl x509 -req -in server.csr -CA server/ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -out server/server.crt -extfile <(printf '%s\n' \
  'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
  'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:cache.test')
openssl verify -CAfile server/ca.crt -verify_hostname cache.test server/server.crt

cat > server/redis.conf <<CONF
port 0
tls-port 6379
bind 0.0.0.0
tls-cert-file /conf/server.crt
tls-key-file /conf/server.key
tls-ca-cert-file /conf/ca.crt
tls-auth-clients no
dir /data
appendonly yes
user default off
user halocta_api reset on #$hash resetchannels &cfg:notify +ping +client|setinfo +publish +multi +exec (+set +del ~halocta:setup:*) (+exists +set ~auth:lock:management-login:*) (+incr +expire ~auth:fail:management-login:*) (+del ~auth:lock:* ~auth:fail:*) (+smembers +srem ~sess:index) (+get +del ~item:sess:index:tacacs:* ~item:sess:index:radius:*)
CONF
)
```

Look for `server/server.crt: OK`. Protect `../halocta-redis`, especially `ca.key`, `server/server.key` and `password`. Neither the CA private key nor the original password is mounted into the Redis server container. The server certificate is valid for 365 days. Keep the same service name when renewing it.

## 2. Start and check Redis

```bash
(
set -euo pipefail
umask 077
cd ../halocta-redis
net=$(cat network)
docker network create --internal "$net"
docker run -d --name "$net" --network "$net" --network-alias cache.test \
  --restart unless-stopped --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
  -v "$PWD/server:/conf:ro" -v "$PWD/data:/data" \
  --entrypoint redis-server "$(cat image)" /conf/redis.conf
docker exec "$net" redis-server --version
)
```

Redis writes data under `../halocta-redis/data`. The temporary container below checks authentication and writes and deletes a temporary key on the same network. Continue only after you see `PASS PING SET DEL`.

```bash
(
set -euo pipefail
cd ../halocta-redis
docker run --rm -i --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
  --network "$(cat network)" --tmpfs /data -v "$PWD/server/ca.crt:/ca.crt:ro" \
  --entrypoint sh "$(cat image)" -ec '
  read -r REDISCLI_AUTH
  export REDISCLI_AUTH
  run_redis_check() {
    redis-cli --raw --tls --cacert /ca.crt --sni cache.test -h cache.test \
      -p 6379 --user halocta_api "$@"
  }
  test "$(run_redis_check PING)" = PONG
  key="halocta:setup:$(cat /proc/sys/kernel/random/uuid)"
  test "$(run_redis_check SET "$key" 1 EX 60 NX)" = OK
  test "$(run_redis_check DEL "$key")" = 1
  echo "PASS PING SET DEL"
' < password
)
```

## 3. Connect both the setup container and the management API

Add the internal network to the API service in Compose. If `compose.override.yaml` already exists, stop and review it before proceeding.

```bash
(
set -euo pipefail
umask 077
set -o noclobber
net=$(cat ../halocta-redis/network)
docker network inspect "$net" >/dev/null
cat > compose.override.yaml <<YAML
services:
  api:
    networks: [default, cache]
networks:
  cache:
    external: true
    name: $net
YAML
)
```

Start Halocta Auth setup. Access the console from a browser on this host. The administrator can configure host authentication services later.

```bash
HALOCTA_PUBLIC_HOST=localhost HALOCTA_HOST_SERVICES=manual \
  WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 \
  bash install.sh
```

**Before submitting in the browser**, connect the temporary setup container to the same network. The following block prints a short container ID on success. Run this block again if the installer creates a new setup container.

```bash
(
set -euo pipefail
net=$(cat ../halocta-redis/network)
setup=$(docker ps -q --filter "label=halocta.setup=$(pwd -P)")
[[ "$setup" =~ ^[a-f0-9]{12}$ ]]
if ! docker ps -q --filter "network=$net" | grep -Fxq "$setup"; then
  docker network connect "$net" "$setup"
fi
docker ps -q --filter "network=$net" | grep -Fx "$setup"
)
```

## 4. Fill in the setup form

Open `https://localhost:8443/` on the deployment host, verify the console certificate as described in the installation guide and read `setup.token` privately. Fill out Data services as follows.

| Field | Value |
|---|---|
| Primary endpoint | `cache.test`, without a scheme or port |
| Port | `6379` |
| Username | `halocta_api` |
| Password | Read the single line in `../halocta-redis/password` in a private local editor. Paste the original password without a trailing newline |
| Service CA | Paste the entire PEM content of `../halocta-redis/server/ca.crt`, including the certificate markers. Keep private keys and the console certificate out of this field |

Return to step 4 of the [installation guide](INSTALL.en.md) to finish setup. Do not start the installer again. Once the console is ready, check the services.

```bash
docker compose ps
curl --noproxy localhost --cacert tls/ca.crt https://localhost:8443/v1/healthz
```

Expect `{"status":"ok"}`. Redis runs separately. You can inspect it locally with `docker logs --tail 20 "$(cat ../halocta-redis/network)"`. Keep raw logs and connection settings private.

## Troubleshooting

- **Certificate error** — Check the host clock, the endpoint name and the CA file. The console uses a separate CA in `tls/ca.crt`.
- **Setup cannot reach Redis** — Repeat the check in step 2 and verify the container ID at the end of step 3. Inside a container, `localhost` points to that container.
- **Errors after sign-in** — Check that `compose.override.yaml` keeps the API on both the default network and the cache network. The temporary key check covers setup operations only. Sessions, login rate limits and configuration notifications need additional ACL permissions. Preserve the data directory while investigating.

This single-host example was tested with TLS, the dedicated user, initial setup and the console health check. See the Redis [installation](https://redis.io/docs/latest/operate/oss_and_stack/install/), [TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/) and [ACL](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) guides for other scenarios. Failover and multi-host deployments were outside this test.
