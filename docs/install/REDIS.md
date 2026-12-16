# 在 Halocta Auth 主机上单独安装 Redis

[返回安装指南](INSTALL.md) · [English](REDIS.en.md)

适用于 **Halocta Auth v0.1.0-rc.2 全新安装**。在一台 Linux x86-64 测试主机上，初始化容器和管理 API 共用一个独立的 Docker 内部网络，通过 `cache.test:6379` 访问 Redis。无需向局域网发布 Redis 端口。安装包不含 Redis 服务端。

已有专用 Redis 的用户可以跳过这份同机示例。请确认两个容器都能到达同一个可写主节点，准备与证书 SAN 匹配的域名或 IP、TLS 端口、专用账号密码和 CA 公开证书。账号权限示例见包内 `START.md` 的「准备 Redis」。向导使用服务端证书校验和 ACL 密码，无法提交客户端证书。请勿为此降低已有服务的安全要求。

## 1. 准备独立实例

按照[安装指南](INSTALL.md)核对并解包后，进入 `halocta-management`，先不要运行 `install.sh`。以下代码块都从这个目录在 Bash 中依次执行，任一步失败先停下检查。使用普通用户和本机 Docker Engine，确认可操作 Docker、OpenSSL 3 和 Compose v2。请预留本机 8443、9443 端口，并使用没有其他 Halocta Auth 部署的测试主机。

本示例使用实测的 Linux AMD64 Redis 7.4.12 镜像摘要。缺少镜像时，Docker 会从上游拉取。离线主机可提前导入相同摘要的镜像。请按所选版本核对 [Redis 许可](https://redis.io/legal/licenses/)，投产前另行核对维护和安全更新。

以下命令在同级新建 `halocta-redis`，生成独立测试 CA、服务器证书和随机密码。配置文件仅保存密码摘要。服务端只接受 TLS，禁用默认用户，通过专用账号访问数据库 0。仅用于新实例，不要将这些用户规则直接应用到已有 Redis。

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

完成后应看到 `server/server.crt: OK`。保护好 `../halocta-redis`，尤其是 `ca.key`、`server/server.key` 和 `password`。CA 私钥及原始密码不会挂入 Redis 容器。服务器证书有效期 365 天，续签时保留相同的服务名。

## 2. 启动并验证 Redis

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

数据文件位于 `../halocta-redis/data`。下面从同一网络上的临时容器验证登录和临时键的写入、删除。仅当输出 `PASS PING SET DEL` 时才继续。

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

## 3. 让向导和管理 API 都能连接 Redis

先把内部网络加入管理 API 的 Compose 配置。已有 `compose.override.yaml` 时停下检查，避免覆盖。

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

现在启动 Halocta Auth 初始化服务。本机浏览器访问管理台，宿主机认证服务由管理员后续配置。

```bash
HALOCTA_PUBLIC_HOST=localhost HALOCTA_HOST_SERVICES=manual \
  WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 \
  bash install.sh
```

**在网页提交前**，执行下一段，把临时初始化容器也接到同一网络。正确执行后会输出容器短 ID。若安装器重新创建了向导容器，请再次执行这一段。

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

## 4. 填写初始化页面

在部署主机打开 `https://localhost:8443/`，按安装指南核验管理台证书，私下读取 `setup.token`。在「数据服务」填写以下内容。

| 字段 | 填写内容 |
|---|---|
| 主节点入口 | `cache.test`，不要加协议或端口 |
| 端口 | `6379` |
| 连接账号 | `halocta_api` |
| 连接密码 | 用本机私密编辑器读取 `../halocta-redis/password` 的单行原始密码，粘贴时去掉换行 |
| 服务 CA 证书 | `../halocta-redis/server/ca.crt` 的完整 PEM 内容，保留首尾证书标记。不要上传私钥或管理台证书 |

回到[安装指南](INSTALL.md)第 4 步完成页面设置。不要重新启动安装器。页面显示管理台已就绪后检查服务。

```bash
docker compose ps
curl --noproxy localhost --cacert tls/ca.crt https://localhost:8443/v1/healthz
```

预期返回 `{"status":"ok"}`。Redis 独立运行，可用 `docker logs --tail 20 "$(cat ../halocta-redis/network)"` 在本机检查。请勿公开原始日志或连接配置。

## 排查

- **证书错误**　检查主机时间、入口名称和 CA 文件。管理台使用的 `tls/ca.crt` 和 Redis 的 CA 用途不同。
- **向导无法连接**　重做第 2 步的验证命令，再检查第 3 步末尾的容器 ID。容器内的 `localhost` 指向容器自身。
- **登录后服务异常**　核对 `compose.override.yaml` 是否保留 API 的默认网络和缓存网络。临时键验证只覆盖首装所需操作。会话、登录限流和配置通知还依赖其他 ACL 权限。请保留数据目录，按具体错误定位。

本示例验证了单机 TLS、专用账号、初始化和管理台健康检查。其他场景请参考 [Redis 安装](https://redis.io/docs/latest/operate/oss_and_stack/install/)、[TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/) 和 [ACL](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) 文档。高可用切换及跨主机部署未在这套示例中验证。
