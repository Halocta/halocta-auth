# Halocta Auth test coverage

[简体中文](TESTED.md) · [Install](START.en.md) · [Device results](PILOT.en.md) · [Report results](HELP.en.md)

Updated 2026-12-16. These results apply to the **full v0.1.0 offline evaluation build** in an isolated Linux x86-64 lab. Other versions require separate verification.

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
