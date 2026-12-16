# Install and enable optional Halocta Auth services

For a fresh v0.1.0-rc.2 installation on Linux x86-64. [简体中文](SERVICES.md) · [Management installation](INSTALL.en.md)

Finish setup in the `halocta-management` directory and verify the HTTPS health check before proceeding. Choose only the services you need. To try a first TACACS+ rule, start with the console and [policy simulation](../../TACACS.en.md). Add a protocol service when you are ready to connect a switch.

| Goal | Services or prerequisites |
|---|---|
| Device administration | TACACS+ on a node, default TCP 49 |
| Wireless or VPN access | RADIUS on a node, default UDP 1812 and UDP 1813 for accounting. The node runtime includes FreeRADIUS |
| Directory authentication | A reachable AD or LDAP directory. The node includes Samba and winbind for AD machine trust |
| Employee application sign-in | SSO in the global site, an employee HTTPS address and writable PostgreSQL |
| Guest access | A network device that supports your access flow. A site-hosted portal also needs RADIUS and a separate HTTPS endpoint |
| Endpoint discovery or address assignment | Site collection or Kea DHCPv4 depending on network needs |
| Mobile codes | privacyIDEA Authenticator on the phone |

## 1. Decide which hosts need access

The local example uses `HALOCTA_HOST_SERVICES=manual` and binds the console on 8443 and the employee listener on 9443 to `127.0.0.1`. Remote nodes cannot enroll using their own localhost. A phone cannot reach these loopback ports directly. Entering a domain name does not change a port binding.

**For a lab with separate hosts**, select a private address and a hostname before the first installation. Both the site node and the management host need access to that URL. The command below can replace the first startup command in the installation guide. Replace the sample IP with an internal IPv4 address owned by the host and use a hostname that resolves to it. Restrict the management port to administrative clients and nodes first. This example keeps SSO local.

```sh
HALOCTA_HOST_SERVICES=manual HALOCTA_PUBLIC_HOST=console.example.org \
WEB_BIND=192.0.2.10 WEB_PORT=8443 SSO_BIND=127.0.0.1 SSO_PORT=9443 \
bash install.sh
```

For the [same-host Redis lab](REDIS.en.md), replace only the command that first runs `install.sh`. Still connect the wizard to the Redis network. Use your actual management hostname and port in the remaining examples and in setup. For an existing deployment, preserve its directory and volumes and review the network path first. A controlled reverse proxy can serve a loopback backend if the management URL, certificate and trusted CA used by the node installer all match the entry point. Do not repeat first installation over existing data.

On the **remote site host**, obtain and verify the public `tls/ca.crt` from the management host through a secure channel. Save it as `management-ca.crt` in your current directory. Never transfer the CA private key. Try the following with your actual address. Expect `{"status":"ok"}`. Resolve any DNS, routing or certificate issues first.

```sh
curl --fail --show-error --cacert ./management-ca.crt https://console.example.org:8443/v1/healthz
```

## 2. Deploy a TACACS+ or RADIUS node

### Use a separate site host

1. Start with a clean Linux x86-64 system with systemd, Bash, flock, GNU tar, gzip, sha256sum and administrator access. Check for port conflicts with `ss -lntu`. Restrict the selected AAA ports to test devices. Keep local diagnostics private.
2. In **Administration → Node management**, select your site or use **Add site** for a branch. Select **Add node**, choose the deployment location and select **Device administration (TACACS+)**, **Network access (RADIUS)** or both. Enter a node ID such as `branch-01` and click **Register node**.
3. Expand **Install from a file → Download installer**. The file contains a one-time token valid for 24 hours. Transfer it only to the intended host. Reissuing the installer invalidates the previous token for a pending node. Alternatively use **Copy install command** in a controlled terminal. Keep it out of shared history and tickets. Use only one method.
4. If you downloaded the file, run these commands on the site host. Adjust the filename to match your node ID.

```sh
chmod 600 ./halocta-branch-01-linux-amd64.run
sudo bash ./halocta-branch-01-linux-amd64.run
systemctl is-active halocta-site.service
ss -lntu
```

In **Node management**, confirm a recent heartbeat, matching configuration versions and a **Running** status for each selected protocol under **Service status**. Review **Site checks**. For failures, inspect `sudo journalctl -u halocta-site.service -n 60 --no-pager` locally. Keep raw logs, identity files and installers private. Never clone an enrolled node directory to add a node.

### Run protocols on the management host instead

Use a controlled systemd host that can reach its own management URL. Only trusted administrators should have write access to the deployment directory and scripts. Do not run a second site installer on this machine.

In **Node management → Management node → Service status**, enable the required protocols. If `halocta-management-host.timer` is active, wait for automatic application. In manual mode, confirm that root can access the same Docker engine, then run `sudo python3 host-services.py` once in the management installation directory. It applies the local protocol and SSO selections and may install or restart services. Repeat after changing those selections. Check node status as above.

## 3. Connect a test device

- Create a regular local test account and set its password in **User Directory**. In **Network Resources → Network Devices**, register the request source IP seen by the node, select the protocol and set a unique device secret. Configure the device with the protocol node address and matching secret. Preserve an emergency account, out-of-band access and an existing administrative session.
- **TACACS+**. In **Access Rules**, limit the rule to the test user and device and select a suitable low-privilege login profile. Try [policy simulation](../../TACACS.en.md), then enable login authentication and shell authorization on the device. Open a new session and check **Authentication log** and **TACACS+ Authorization Log** separately. Check effective privileges for the allowed user and confirm that an unauthorized user cannot get a shell.
- **RADIUS**. In **RADIUS Access Permissions**, create a test profile with session limits, VLAN or ACL as required. In **Access Rules**, select RADIUS, restrict the user or group, device and access scenario, select the profile and enable the rule. Send a request from the device. Check **Authentication log** and **RADIUS Authorization Log**, then verify the endpoint’s actual network permissions. Before using 802.1X, check the EAP method, server certificate and client trust.
- Check both allow and deny outcomes. Avoid broad permit rules during troubleshooting. Stop the cutover and restore the device configuration if privileges differ from expectations.

## 4. Connect AD or LDAP

Create a directory in **Identity Sources**. Configure the server, encrypted transport, issuing CA, search base and dedicated bind credentials. Test the source and include it in the target site’s identity source order. The console tests from the management host. Authentication nodes also need DNS and directory access.

If your method requires AD machine trust, open **Node management → Edit site → RADIUS domain routing**. Add the AD source, DNS domain, NetBIOS domain and site join point ID. Save and wait for the RADIUS node to report. Verify domain DNS, clock synchronization, computer name and delegated join rights for the bind account. In node details, select **Join Active Directory → Join domain**. Confirm trust and test both allowed and denied directory access. Skip this section for local accounts only.

## 5. Enable employee SSO

1. In **Node management**, expand the management node in the global site and enable **Single sign-on (SSO)** under **Service status**. In manual mode run the following in the management installation directory as the original deployment user. Repeat the first command after changing the local SSO state. With automatic application, just check status.

```sh
python3 host-services.py --sso-only
docker compose ps sso sso-web
```

2. Wait for readiness. Open the employee HTTPS origin from setup with `/employee/` appended. For the local example with localhost and port 9443 only, use `https://localhost:9443/employee/`. For a dedicated domain check DNS, certificates, proxy routing and ports. Route employee traffic to the SSO listener.
3. In **Portals and Applications → SSO applications**, register a test application and restrict the allowed groups. For OIDC, enter the launch URL and exact redirect URI, keep the client secret private and obtain the issuer and endpoints under **OIDC endpoints**. For SAML, create the application, give the application owner the IdP settings and signing certificate, then import SP metadata or enter the SP settings before enabling it.
4. Start sign-in from the application. Verify the callback, account and scope. Confirm denial for a separate account outside the allowed group. A standalone SSO instance also requires a database role and signing credentials. Registering a node alone cannot start that instance.

## 6. Deploy a guest portal

**Device-hosted sign-in** uses the device’s RADIUS configuration and access rules. For an external form, obtain the device URL under **Network Devices → Portal redirect settings** and verify that its external HTTPS form service has been deployed. The management NGINX listener returns 404 for `/portal/`. Give guests a separate entry point.

**Site-hosted guest flows** require a RADIUS node, guest hostname, trusted HTTPS certificate and a gateway that enforces access.

1. In **Portals and Applications → Portal management**, create a portal and define its URL identifier, domain and matching device, SSID or subnet. Choose workflows such as account sign-in, registration or employee approval and associate a scoped allow rule. If approval is mandatory, check for other sign-in routes.
2. For the generic gateway, configure the gateway in **View site reports** and generate a gateway configuration bundle. Follow the included `packages/portal-gateway/guest-portal.md` for the entry point, site and gateway files. Deliver `sites/<site>/portal.json` only to the corresponding site. Give each gateway only its own key. Regenerating a bundle rotates its keys. Check the deployed version first.
3. On a native node, the host directory `/var/lib/halocta-site` appears inside the service as `/var/lib/halocta`. For example, place the site’s `portal.json` and certificate material in a protected host directory `/var/lib/halocta-site/guest/`. Use service-side paths for `cert_file` and `key_file`. Check `origin` and `listen`. Use a plaintext listener only on loopback behind a local HTTPS proxy. Run `sudo systemctl edit halocta-site.service` and add the following.

```ini
[Service]
Environment=HALOCTA_PORTAL_CONFIG=/var/lib/halocta/guest/portal.json
```

4. In a test window run `sudo systemctl restart halocta-site.service`. Protocols on this node will briefly stop. Check site reports, gateway status and certificates. Verify access to DNS and the portal before sign-in from the guest network. Use a real endpoint to test redirection, sign-in, access and expiry. Opening a portal URL manually lacks a gateway session and cannot verify access.

## 7. Enable DHCP or discover endpoints

If DHCP is already in place, use **Endpoint discovery → Collection sources** to configure relay copies or mirror capture and retain the existing server. Observation alone does not require Kea address assignment.

For active assignment, use an isolated test VLAN without another DHCP server. Under **Network Resources → DHCP service**, select a site and click **Add scope**. Choose the node, actual interface, IPv4 subnet, pool, gateway, DNS and lease duration. Exclude the gateway, nodes and static addresses. Confirm the node applied the target revision, then renew a test lease and check the server, gateway and DNS. Look up the actual interface MAC in endpoint discovery. See `site-dhcp.md` in the installation directory for HA, migration and existing leases.

## 8. Enroll a mobile authenticator

In **Enrollment and email**, verify the enrollment address. Email invitations also need a mail delivery service. In **User Directory → Enroll authenticator**, start enrollment for a test account. Install privacyIDEA Authenticator from [Google Play](https://play.google.com/store/apps/details?id=it.netknights.piauthenticator) or the [App Store](https://apps.apple.com/app/id1445401301). Halocta Auth handles verification without a separate privacyIDEA server.

Verify the enrollment URL before scanning the QR code. Enter the app’s response string and current six-digit code. Wait for synchronization to the target node before requiring a code in a compatible test sign-in flow. Keep an administrator recovery path. Do not share QR codes, invitations or codes. See [Mobile authenticator](../../COMPONENTS.en.md).

**Verification scope**. These instructions were checked against the rc.2 archive, console and service code. See [test coverage](../../TESTED.en.md) for the fresh installation and console checks. This guide has not been validated end to end on physical network devices, enterprise directories, live guest gateways or phones.
