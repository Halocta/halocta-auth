# From a clean Linux host to the first sign-in

[简体中文](INSTALL.md) · [Download v0.1.0-rc.2](https://github.com/Halocta/halocta-auth/releases/tag/v0.1.0-rc.2) · [Test coverage](../../TESTED.en.md)

Use a **fresh Linux x86-64 installation**. One isolated Ubuntu 24.04 host is enough for this lab. You can sign in and simulate access rules before connecting switches or Active Directory. Keep existing deployment directories, volumes and business databases separate.

| Component | Who installs it | Where to start |
|---|---|---|
| Docker, Compose and command-line utilities | Host administrator | Step 1 |
| Redis 7.4 with TLS | Host administrator or an existing dedicated instance | [Prepare Redis](REDIS.en.md) |
| PostgreSQL 16 | Let the wizard create it for a first trial, or connect an external service | [Choose a database](POSTGRESQL.en.md) |
| Management API, web console and NGINX | The installer starts these services | Steps 3–5 |
| Site nodes, TACACS+, RADIUS, SSO, Portal, directory and mobile authenticator | Configure after signing in | [Service setup and checks](SERVICES.en.md) |

## 1. Prepare the host

If Docker Engine and the Compose plugin are installed, go straight to the checks below. The example uses the distribution packages on a clean Ubuntu 24.04 host with Universe enabled. If your host uses Docker’s own repository, follow the [Docker installation instructions](https://docs.docker.com/engine/install/ubuntu/) and keep the two package families separate.

```bash
sudo apt-get update &&
sudo apt-get install docker.io docker-compose-v2 python3 ca-certificates openssl curl gawk coreutils util-linux tar bash &&
sudo systemctl enable --now docker
```

Use the same authorized deployment account throughout. [Docker group membership grants substantial host privileges](https://docs.docker.com/engine/install/linux-postinstall/). Keep the Docker socket restricted.

```bash
uname -m
python3 -c 'import sys; assert sys.version_info >= (3, 11)'
docker info --format '{{.OSType}} {{.Architecture}}'
docker compose version
ss -ltn '( sport = :8443 or sport = :9443 )'
```

Expect `x86_64`, a working Docker daemon, Python 3.11 or later and Compose with `docker compose up --wait` support. The port check should show only a header. This lab binds 8443 and 9443 to loopback. For direct access from other hosts or devices, read the [service guide](SERVICES.en.md) first and decide on DNS, certificates, listener addresses and access restrictions before installation.

## 2. Download, verify and unpack

Open Bash in a directory with space for the archive, extracted files and Docker storage. The following commands create `halocta-rc2`. The last line should print `v0.1.0-rc.2`. Stop if the directory already exists or verification fails. Preserve the existing files and check the cause. The Source code downloads on GitHub are for building from source.

```bash
umask 077
pkg=halocta-0.1.0-rc.2-linux-amd64.tar
base=https://github.com/Halocta/halocta-auth/releases/download/v0.1.0-rc.2
digest=4784e283a3710d7242632e03506c8a4433d06822820d2118a682f8af720e68dd
mkdir halocta-rc2 && cd halocta-rc2 &&
curl --fail --location --proto '=https' --retry 3 -o "$pkg" "$base/$pkg" &&
curl --fail --location --proto '=https' --retry 3 -o "$pkg.sha256" "$base/$pkg.sha256" &&
test "$(cat "$pkg.sha256")" = "$digest  $pkg" &&
sha256sum -c "$pkg.sha256" &&
tar --same-permissions -xf "$pkg" &&
cd halocta-management &&
sha256sum --quiet -c SHA256SUMS &&
cat VERSION
```

Keep this terminal open. Continue from `halocta-management`. For an offline host, transfer both verified files from a connected machine. Obtain Redis and its installation materials separately.

## 3. Choose a Redis endpoint and start setup

**No existing Redis instance**　Follow the [same-host Redis lab](REDIS.en.md). It starts the installer and connects the setup container to the Redis network. Go directly to step 4 when done. Skip the command below.

**Existing Redis instance**　Obtain a writable primary hostname or IP, TLS port, dedicated ACL username, password and issuing CA certificate. Both the setup container and the management API must reach the same endpoint. Review the [ACL example](../../START.en.md#prepare-redis), then run this command once.

```bash
HALOCTA_HOST_SERVICES=manual HALOCTA_PUBLIC_HOST=localhost \
WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 \
bash install.sh
```

The installer loads three images, creates the certificates and one-time token and starts the temporary setup wizard. The database and API may still be offline at this point. For an external database, now prepare the storage key and empty database as described in the [PostgreSQL guide](POSTGRESQL.en.md).

## 4. Complete the wizard

```bash
openssl x509 -in tls/ca.crt -noout -fingerprint -sha256
curl --noproxy localhost --fail --cacert tls/ca.crt https://localhost:8443/v1/setup/status
```

Open `https://localhost:8443/` on the deployment host. For remote administration, run `ssh -N -L 8443:127.0.0.1:8443 user@host` on your workstation with your own SSH destination. Keep the tunnel open and visit the same URL locally. Obtain this installation’s `tls/ca.crt` through a trusted channel and verify the fingerprint before trusting it in a dedicated lab browser. Keep `tls/ca.key` protected on the deployment host. Resolve certificate errors before continuing.

| Wizard page | What to enter |
|---|---|
| 为站点命名 · Site | Use a recognizable site name. Read `setup.token` privately on the host and enter it in the wizard. Keep it out of URLs, screenshots and issues |
| 连接数据服务 · Data services | For a first trial choose 由系统创建 for PostgreSQL. Enter the Redis primary, port, ACL username, original password and public Redis CA in PEM format. The console and Redis CAs have separate purposes |
| 设置服务域名 · Service addresses | Keep `https://localhost:8443` for this lab. Accept the employee default and leave the guest address for later. Explicit management, employee and guest origins must be distinct |
| 创建管理员账号 · Administrator | Create an administrator with a unique strong password of at least 12 characters. Review the summary, select 初始化系统 and wait for 管理台已就绪 |

![The Redis form in the setup wizard](setup-storage.png)

## 5. Verify the result

```bash
docker compose ps
curl --noproxy localhost --fail --cacert tls/ca.crt https://localhost:8443/v1/healthz
grep -x 'HALOCTA_FIRST_RUN=ready' .env && test ! -e setup.token && echo OK
```

The management API and web service should be running. A managed database also appears in Compose. The health endpoint should return `{"status":"ok"}`. The installer marks the host `ready` and removes the token after its final health check. If the page has just become available, wait briefly and repeat the last check.

Sign in as the new administrator. Open the policy simulator under 策略与授权 → 策略模拟. Select TACACS+ and enter the example address `192.0.2.15` and username `lab-reader`. A clean installation should deny the request. Simulation checks policy only. Continue to [test allow and deny rules](../../TACACS.en.md) or [deploy a site service](SERVICES.en.md).

## Troubleshooting

| Symptom | What to check |
|---|---|
| Cannot reach the console | Run the step 4 curl command on the host. Check ports, the SSH tunnel and browser certificate trust. The temporary wizard runs separately and appears in `docker ps` |
| Submission returns to data services | Read the specific error. Check for container localhost, a certificate hostname mismatch or missing temporary key write and delete permissions. Correct and submit again |
| Retry initialization appears | Confirmed settings will be reused. Review `.first-run.log` privately, DNS and service health on the host. Fix the cause before retrying. Preserve the volumes and original keys |
| Administrator login works but devices cannot authenticate | This lab uses manual mode. Follow the [service guide](SERVICES.en.md) to deploy a node, then check listeners, device registration and rules |

Protect `.env`, `deployment.json`, `secrets/`, `tls/` and database backups. Share only the version, reproduction steps and redacted errors when reporting problems.
