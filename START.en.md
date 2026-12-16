# Install Halocta Auth locally

These instructions use the candidate archive built from [source](BUILD.en.md). Check the archive name and digest against its build record. Older bundles may have a different layout.

[简体中文](START.md) · [Home](README.en.md) · [Next, check a TACACS+ rule](TACACS.en.md)

**Fresh install check**　Use a dedicated host and new volumes. Existing volumes, databases and restored backups can retain data. If you see unfamiliar accounts or rules, stop connecting devices and check the installation directory, data services and volume origin. Preserve existing volumes. [Check the expected initial state](TESTED.en.md).

This fresh-install lab uses the full v0.1.0-rc.1 offline package on a dedicated Linux x86-64 host. The example binds to loopback. Run the browser on the installation host. Use an empty directory and keep existing deployments separate.

Have Docker Engine, Compose v2, Bash, Python 3.11 or later, OpenSSL, curl, GNU tar, awk, sha256sum and flock available. The installer account must have Docker access. Check `docker compose version` first.

1. Obtain the archive and checksum file from a trusted distributor. Compare the SHA-256 against an independently trusted value. Stop on any mismatch. The commands stop before extraction if the archive root differs from `halocta-management`. Check the matching guide and checksum, even when filenames look identical.
2. In the empty directory run the commands below. If ports 8443 or 9443 are busy, select unused ports and update the URLs accordingly.

```sh
sha256sum -c halocta-0.1.0-rc.1-linux-amd64.tar.sha256 &&
tar -tf halocta-0.1.0-rc.1-linux-amd64.tar | awk -F/ 'NR==1 {root=$1} $1!=root {bad=1} END {exit bad || root!="halocta-management"}' &&
tar --same-permissions -xf halocta-0.1.0-rc.1-linux-amd64.tar &&
cd halocta-management &&
HALOCTA_HOST_SERVICES=manual WEB_BIND=127.0.0.1 SSO_BIND=127.0.0.1 WEB_PORT=8443 SSO_PORT=9443 bash install.sh
```

3. Open the HTTPS address printed by the installer, for example `https://localhost:8443/`. Verify trust using this installation’s `tls/ca.crt`. Read `setup.token` privately on the host and enter it in the wizard. Keep it out of URLs, command arguments and screenshots.
4. Confirm site information and time. Let the system create PostgreSQL and Redis. Check the console address and use distinct hostnames for SSO and the guest portal when prompted. Entering a hostname does not activate a service.
5. Create the first super administrator, initialize the system and wait for the console to become ready. Sign in and check the services from the installation directory.

```sh
docker compose ps
curl --cacert tls/ca.crt https://localhost:8443/v1/healthz
```

Expect `{"status":"ok"}`. You can now [simulate a rule](TACACS.en.md). The administrator account is for the console. A fresh installation has no network users or permit rules.

**Before a live test**, provision an isolated test node using the matching node deployment guide from your distributor. Manual mode does not automatically install host authentication services. Check service status and reachability before changing a device. The console port serves a different purpose from the TACACS+ listener.

**Test scope**　The checksum, installation, wizard, administrator sign-in and health check were verified locally using available loopback ports. This test did not cover upgrades, physical devices or vendor firmware.
