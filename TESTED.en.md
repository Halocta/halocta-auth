# Halocta Auth test coverage

[简体中文](TESTED.md) · [Install](START.en.md) · [Device results](PILOT.en.md) · [Report results](HELP.en.md)

## v0.1.0-rc.2 with external Redis · 2026-12-16

In an isolated Linux x86-64 lab, the installer created PostgreSQL and loaded only three images, Alpine, NGINX and PostgreSQL. We ran Redis 7.4.12 separately and connected the [setup wizard](START.en.md) over TLS with a dedicated ACL user. The service rejected requests for bundled Redis, an incorrect CA and a wrong password. Correcting the settings allowed setup to finish with the same one-time token.

Before the first login we checked 72 top-level tables, 57 of them empty. Administrator sign-in, user group lookup, the HTTPS health check and default denial in the TACACS+ policy simulator passed. This run did not cover Redis failover, upgrades or physical devices.

## v0.1.0-rc.1 candidate · 2026-12-16

We ran [two clean installations](START.en.md) on Linux x86-64 with the same archive and separate new volumes. Both passed HTTPS health checks, administrator sign-in, and queries for roles and guest sessions. Before first sign-in, row counts matched across all 72 top-level tables. Of those, 57 were empty. Redis held no keys. Each installation had its own ID, TLS keys and storage key. With no rules configured, the TACACS+ simulator denied access as expected.

We extracted the site daemon from the candidate and ran three loopback cases each for ASCII and PAP. The matching account received a level 1 shell. A second account authenticated successfully but was denied a shell. An incorrect password failed authentication.

Separate [source tests](BUILD.en.md) used disposable PostgreSQL, LDAP and Redis instances to check directory sign-in, SAML continuation, single-use authorization codes and Redis over TLS. Physical devices, production directories, upgrades and failover still need testing.

## Branch outage lab

**Headquarters disables an account while a branch is offline. Can that account still open a new device session?**

In this lab, yes. The TACACS+ service at the branch was still using the configuration it had received before the outage. After it loaded the update, the same login failed. We tried a second, active account to confirm that the service was still responding.

### Four new connections

Local test accounts A and B started with the same device access. We synchronized the branch, made the management endpoint unreachable, then disabled only account A in the second configuration on the test endpoint. Each row used a new connection.

| Attempt | Management configuration | Branch service configuration | TACACS+ response |
|---|---|---|---|
| A signs in with the link up | Version 1 | Version 1 | Authentication passed and shell authorization returned privilege level 1 |
| A signs in again during the outage | Version 2, A disabled | Version 1 | Authentication still passed and shell authorization returned level 1 |
| A signs in after reconnection and reload | Version 2 | Version 2 | Authentication failed. The client sent no shell request |
| B signs in on the same node | Version 2 | Version 2 | Authentication passed and shell authorization returned level 1 |

To verify an account change, check **which configuration the branch service is using**. Network connectivity can return before the new policy takes effect. We did not measure that interval or test termination of existing sessions.

### Where the three records went

We waited for the first login’s records to be acknowledged before interrupting the connection. The second login left **one authentication record, one shell authorization record and one accounting start record** at the branch.

On reconnection, the test receiver first acknowledged a sequence number below the authentication record it had received. All three records remained queued. The node retried the same authentication sequence number. The queue emptied once the receiver acknowledged all three streams in full. This tests sender retention and retry behavior. Database persistence and deduplication on the management side require separate checks.

### Checks for a staging site

1. Keep out-of-band access available at an isolated site. Use two local accounts with no production privileges. Confirm that both can sign in as expected.
2. Interrupt only the test node’s connection to management. Keep the device-to-node path available. Disable A in management and initiate a fresh login from the device.
3. Restore connectivity. In **Deployment & Nodes**, compare **Config version** on the management and site nodes. Check **Last contact** and **Events waiting**. During the outage the console shows the last reported state. Once versions match, retry A and B on fresh connections.
4. Check the records for the outage interval in management and verify the actual privileges on the device. At sites with multiple nodes, confirm which one handled each request.

**Scope** · 2026-12-16, Linux x86-64, Go 1.26.12, [source 0335e0d](https://github.com/Halocta/halocta-auth/tree/0335e0d50fc9ab3b288e54438871f3104094bc1f). The lab used the project’s TACACS+ client, site daemon and node agent configuration and forwarding logic. A loopback HTTPS fixture simulated management. The harness triggered configuration fetches and forwarding in separate steps. All three runs agreed. Physical switches, production WAN links and enterprise directories were outside the test. For AD or LDAP, check directory reachability separately.

## v0.1.0 offline evaluation build

The following results cover the earlier evaluation build and its accompanying lab exercises.

| Area | What we checked | What remains unverified |
|---|---|---|
| Fresh install | Archive integrity, extraction, console startup and HTTPS health check passed | Upgrades, recovery and failover |
| Initial setup | One-time token, managed data services, entry hostnames and the first administrator sign-in | External databases and enterprise directories |
| Initial data | Database and cache checked after setup and before first login. No business records | Reused volumes or external databases |
| TACACS+ policy | Four simulations covering an empty rule set, an allow, a different user and another registered device | Simulation does not verify passwords or grant privileges |
| TACACS+ protocol | Three TCP loopback cases each for ASCII and PAP, checking login and shell authorization responses | Effective device permissions, command authorization and accounting persistence |
| RADIUS, Wi-Fi and VPN | No end-to-end access test in this round | Firmware-specific login, VLAN, ACL and network access |
| Guest access and SSO | Entry hostname settings checked | Live guest access, application callbacks and directory sign-in |

## Management link interruption

All 44 local checks for the node agent, site configuration, snapshots and event queues passed. A separate isolated test found that a new node had no configuration to serve. After saving a snapshot, the site could still read that version when management was unreachable. On reconnection, the event remained queued until acknowledged. Login across a WAN outage, failover and directory loss remain untested on physical devices.

## Separate checks for phone authentication

All 14 local development tests passed. Seven covered one-time codes, time windows and privacyIDEA enrollment, five covered TACACS+ second-factor handling and two covered RADIUS challenges and protocol policies. These ran separately from the offline package checks above. Android and iPhone enrollment, phone replacement and prompts on real network devices still need field testing.

## What to expect after setup

On a clean host directory with new volumes and managed data services, the administrator created in the wizard can sign in to the console. The new installation retains the site, setup audit event, 4 empty groups, 7 built-in command sets and 9 TACACS+ profiles. The console administrator receives no automatic network device access.

Before the first login, we checked 72 top-level tables, of which 57 were empty. We found no preloaded network users, devices, access rules, endpoints, guest requests, user sessions, authentication or accounting history, application registrations or configuration backups. Redis contained no keys. Demo accounts shown in screenshots are absent from a new installation.

## Device results

No physical device model has passed a field test in this round. [Share a redacted result](HELP.en.md) with the vendor, model, firmware, deployment mode, authentication method, effective privileges and retest date. We distinguish simulations, loopback tests, virtual appliances and physical devices.
