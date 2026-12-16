# Components used by Halocta Auth

[简体中文](COMPONENTS.md) · [Home](README.en.md)

## Setting up the phone authenticator

Halocta Auth uses **[privacyIDEA Authenticator](https://netknights.it/en/products/privacyidea-authenticator-app/)** for two-step enrollment. Get this third-party app from [Google Play](https://play.google.com/store/apps/details?id=it.netknights.piauthenticator) or the [App Store](https://apps.apple.com/app/id1445401301). Halocta Auth handles enrollment and code verification. No separate privacyIDEA server is required.

1. **Enroll the phone.** Check the HTTPS address in your administrator’s invitation. Confirm your identity with your work account. An administrator can also assist in person. Scan the QR code with the app.
2. **Confirm enrollment.** Enter the string displayed by the app in the phone response field, then enter the current six-digit code in the second field. Wait for confirmation that the authenticator is ready.
3. **Sign in.** If the sign-in policy requires a second factor, follow the prompt for the current code. It changes every 30 seconds. If codes fail repeatedly, check the clocks on both the phone and server.

[Two-step enrollment](https://privacyidea.readthedocs.io/en/stable/workflows_and_tools/2step/index.html) combines information from the server and the phone to derive the key. An app that only scans standard TOTP codes may lack the response step. The phone can generate codes offline. The sign-in page still needs to reach the service.

**Changing phones.** If you still have the old phone, use your work account and the old authenticator’s code to enroll the replacement. If you’ve lost it, contact your administrator promptly to verify your identity, mark the old token as lost and arrange enrollment.

**Keep enrollment data private.** Never share the QR code, invitation link, phone response or sign-in code. A phishing site can relay a manually entered code. See [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html). Physical phone enrollment and replacement remain unverified in this round. See the [test results](TESTED.en.md).

## What runs at each site

| Role | Responsibilities | Dependencies and limits |
|---|---|---|
| Central management | The console and management API maintain identities, devices and policies, and collect status and logs | A fresh install starts management services only. You can also enable a network authentication node on this host |
| Network authentication node | The agent fetches a configuration snapshot over HTTPS. Local TACACS+ or FreeRADIUS and its authentication service use it | Initial registration and synchronization require management connectivity. Point devices at the nodes and configure server selection and failover on the devices |
| Guest portal | Sites handle guest workflows. A shared entry point can route to multiple sites. An external form may also post back to the device | The device or gateway enforces access. Central device grants and wireless device quota checks need management connectivity |
| Employee SSO | The global site’s employee portal serves OIDC and SAML on the management host or another host | It requires a reachable entry point and writable PostgreSQL. Network authentication snapshots cannot sustain it |

**Check a policy rollout.** Review the last heartbeat, configuration version, identity source reachability and local event backlog. After recovery, check that versions converge and queues drain. Extra authentication nodes do not provide automatic failover for the front end, database or directory.

## Deployment components

The table covers the v0.1.0-rc.2 management package and site runtime for Linux x86-64. It identifies the Redis service supplied by the operator separately.

| Area | Component and version | Role |
|---|---|---|
| Console entry point | NGINX 1.30.9 | Serves HTTPS and proxies management requests |
| Configuration and records | PostgreSQL 16.16 | Stores configuration, accounts and audit data |
| Shared state | External Redis, tested with 7.4.12 | Sessions, rate limits and configuration notifications. [Prepare TLS and a dedicated user](START.en.md#prepare-redis) |
| RADIUS node | FreeRADIUS 3.2.11+git | Processes RADIUS and EAP requests and connects to the platform’s authentication and policy services |
| Domain integration | Samba tools and winbind 4.15.13 | Provide domain membership and MS-CHAPv2 verification where configured |
| Site address service | ISC Kea DHCPv4 3.0.5 | Allocates IPv4 addresses when active DHCP is enabled |
| Console | React 18.3.1 and Ant Design 5.29.3 | Render console views and forms |
| Backend libraries | pgx 5.9.2, go-redis 9.7.3 and go-ldap 3.4.15 | Connect to the database, shared state and directory services |
| Application sign-in | go-oidc 3.15.0, crewjam/saml 0.6.3 and go-jose 4.1.6 | Support identity protocols and signature handling |

Halocta Auth implements TACACS+ in Go. FreeRADIUS handles the RADIUS path. TypeScript and Vite are frontend build tools. The full offline package includes the compiled web interface.

**Evidence**　NGINX, PostgreSQL and external Redis versions were read from processes running in an isolated installation. Other versions were checked against the package inventory, frontend component list and build records. Inclusion does not establish service activation or compatibility with a particular device.

**Licensing**　Operators obtain and maintain their own Redis server. Consult the [Redis licensing table](https://redis.io/legal/licenses/) for the selected version. The included Go client has its own license.
