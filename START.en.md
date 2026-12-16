# Install Halocta Auth locally

These instructions use the candidate archive built from [source](BUILD.en.md). Check the archive name and digest against its build record. Older bundles may have a different layout.

[简体中文](START.md) · [Home](README.en.md) · [Next, check a TACACS+ rule](TACACS.en.md)

**Fresh install check**　Use a dedicated host and new volumes. Existing volumes, databases and restored backups can retain data. If you see unfamiliar accounts or rules, stop connecting devices and check the installation directory, data services and volume origin. Preserve existing volumes. [Check the expected initial state](TESTED.en.md).

This fresh-install lab uses the v0.1.0-rc.2 management package on a dedicated Linux x86-64 host. The example binds to loopback. Run the browser on the installation host. Use an empty directory and keep existing deployments separate.

Have Docker Engine, Compose v2, Bash, Python 3.11 or later, OpenSSL, curl, GNU tar, awk, sha256sum and flock available. The installer account must have Docker access. Check `docker compose version` first.

**[Prepare Redis](#prepare-redis) before installation.** This package includes optional PostgreSQL. You supply a separate Redis service with a reachable TLS endpoint.

1. Obtain the archive and checksum file from a trusted distributor. Compare the SHA-256 against an independently trusted value. Stop on any mismatch. The commands stop before extraction if the archive root differs from `halocta-management`. Check the matching guide and checksum, even when filenames look identical.
2. In the empty directory run the commands below. If ports 8443 or 9443 are busy, select unused ports and update the URLs accordingly.

```sh
sha256sum -c halocta-0.1.0-rc.2-linux-amd64.tar.sha256 &&
tar -tf halocta-0.1.0-rc.2-linux-amd64.tar | awk -F/ 'NR==1 {root=$1} $1!=root {bad=1} END {exit bad || root!="halocta-management"}' &&
tar --same-permissions -xf halocta-0.1.0-rc.2-linux-amd64.tar &&
cd halocta-management &&
HALOCTA_HOST_SERVICES=manual WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 bash install.sh
```

3. Open the HTTPS address printed by the installer, for example `https://localhost:8443/`. Verify trust using this installation’s `tls/ca.crt`. Read `setup.token` privately on the host and enter it in the wizard. Keep it out of URLs, command arguments and screenshots.
4. Confirm site details and time. In Data services, let the installer create PostgreSQL or connect an existing database. For Redis enter the writable primary hostname or IP, TLS port, dedicated username and password, and the issuing CA certificate in PEM format. Paste only public certificates. Confirm the console, SSO and guest portal addresses. Entering a hostname does not activate a service.
5. Create the first super administrator, initialize the system and wait for the console to become ready. Sign in and check the services from the installation directory.

```sh
docker compose ps
curl --cacert tls/ca.crt https://localhost:8443/v1/healthz
```

Expect `{"status":"ok"}`. You can now [simulate a rule](TACACS.en.md). The administrator account is for the console. A fresh installation has no network users or permit rules.

**Before a live test**, provision an isolated test node using the matching node deployment guide from your distributor. Manual mode does not automatically install host authentication services. Check service status and reachability before changing a device. The console port serves a different purpose from the TACACS+ listener.

**Test scope**　The checksum, installation, wizard, administrator sign-in and health check were verified locally using available loopback ports. This test did not cover upgrades, physical devices or vendor firmware.

## Prepare Redis

[Install Redis](https://redis.io/docs/latest/operate/oss_and_stack/install/) separately or ask your administrator for a dedicated writable instance. The installer does not download a Redis server. We tested the following setup on a single Redis 7.4.12 instance.

1. Both the setup container and the management API container must reach the same endpoint, for example `cache.example.org`. Inside a container, `localhost` points back to that container. Names visible only on a Compose network may fail to resolve in the wizard.
2. Configure [TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/) on a restricted internal network. The server certificate SAN must include the hostname or IP you enter. The wizard verifies the server certificate and uses ACL credentials. It cannot present a client certificate. If your organization requires mutual TLS, confirm that a suitable endpoint is available before proceeding.
3. Create a dedicated user. This single line is an example [Redis ACL](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) user file entry for database 0 on a dedicated instance. Keep the `#` and replace `<SHA256_HEX>` with the SHA-256 digest of a strong random password in 64 lowercase hexadecimal digits. Enter the original password in the wizard. Preserve existing administrator rules.

```text
user halocta_api reset on #<SHA256_HEX> resetchannels &cfg:notify +ping +client|setinfo +publish +multi +exec (+set +del ~halocta:setup:*) (+exists +set ~auth:lock:management-login:*) (+incr +expire ~auth:fail:management-login:*) (+del ~auth:lock:* ~auth:fail:*) (+smembers +srem ~sess:index) (+get +del ~item:sess:index:tacacs:* ~item:sess:index:radius:*)
```

When you submit, the wizard runs `PING`, writes a unique key with a 60-second expiry and deletes it immediately. If you return to Data services, check DNS from both containers, the TLS port, the CA and account permissions, then correct the settings and submit again. This check covers only those operations. Verify permissions for sessions, rate limits and notifications before using those features. Keep `.env`, `deployment.json`, private keys and full container configurations private.
