# ![Halocta](images/halocta.png) Halocta Auth

[简体中文](README.md) · [Build from source](BUILD.en.md) · [Download v0.1.0-rc.2](https://github.com/Halocta/halocta-auth/releases/tag/v0.1.0-rc.2) · [Installation guide](docs/install/INSTALL.en.md) · [TACACS+ lab](TACACS.en.md) · [Test results](TESTED.en.md) · [Components and authenticator](COMPONENTS.en.md) · [Troubleshooting](HELP.en.md)

Halocta Auth is a self-hosted identity platform. You can manage who can sign in to switches and routers, who can connect to Wi-Fi and VPNs, and how employees sign in to internal applications.

## Distributed deployment across offices

Suppose the link to headquarters goes down. The branch LAN still works, and an engineer needs to sign in to a local switch to diagnose the outage. If the login request also has to cross that link, troubleshooting can stall before it starts.

With Halocta Auth, you can **manage policies centrally and authenticate at each site**. Switches, wireless controllers and VPN gateways send requests directly to a nearby node. Checks the site can complete locally avoid a round trip over the WAN.

![Head office and branch devices use their respective site nodes. Nodes fetch policy and report status and events to central management over HTTPS.](images/topology-en.png)

- **Manage access in one place.** Maintain accounts, device groups and rules in one console. Check each node’s configuration version and status. Sites can use different identity sources.
- **Keep authentication local.** Run one or more nodes per site with TACACS+, RADIUS or both. For a single site, the management host can also run a node.
- **Review events centrally.** Nodes queue authentication, authorization and accounting events locally. They retry unacknowledged records when connectivity returns.

**Can a user still sign in if headquarters disables their account during an outage?** In three loopback trials, the branch accepted a new login until its TACACS+ service loaded the updated configuration. [See the four login attempts, queued events and staging checklist](TESTED.en.md#branch-outage-lab).

The lab used local accounts. For AD or LDAP, check whether the branch can reach the directory. [Review component dependencies](COMPONENTS.en.md).

## Why I built Halocta Auth

I work at a small company. Even on a tight budget, we need to know who can sign in to a device, who can change its configuration and where to look when something goes wrong. I wanted one system I could deploy and maintain myself.

I have limited programming experience, but I know what I need when I manage a network. When I saw how much AI could help me write and debug code, I thought, “Why not try building it myself?” That’s how Halocta Auth started.

## If every login says `admin`, who changed the configuration?

Imagine a few people share one administrator account. The network starts acting up after a change. You check the switch logs and find three logins last night, all under `admin`. Finding out what happened starts with asking everyone who was on duty.

On a switch that supports TACACS+, each person can use an individual account for day-to-day administration. That lets you answer three separate questions.

| Question | How to approach it in Halocta Auth |
|---|---|
| Who can access these devices? | Group the devices and write rules for individuals or user groups. Adjust access centrally when someone changes roles. |
| What can each person do? | Assign different privileges to people checking status and those making changes. Use command sets if the device supports command authorization and has it enabled. |
| Where do I look after an incident? | Check authentication and authorization records by time, device and account. If the device sends command accounting records, review the reported commands as well. |

A login record tells you which account signed in. To confirm what actually changed, check the device’s configuration change log too.

![The simulator matches lab-reader to lab-readonly on the selected switch](images/allowed-en.png)

*Use the simulator to see which rule matches a monitoring account before connecting a device. This isolated v0.1.0 lab example sends no login request to a switch.*

[Try the TACACS+ permissions lab](TACACS.en.md)

## Why privacyIDEA Authenticator for a second factor?

I wanted people to use the phones they already have so we could avoid buying a hardware token for every user. Once enrolled, the phone generates six-digit codes offline. There’s no SMS to wait for.

I also had a security question. **Could someone who photographed the enrollment QR code generate the same codes on a second phone?**

Halocta Auth uses [two-step enrollment](COMPONENTS.en.md). After scanning, the phone generates a string you enter on the enrollment page. That extra step means a photo of the QR code alone can’t reproduce the enrolled token. For everyday sign-ins, enter the current code when prompted.

## Where it fits

| What you need | Where to start | What to check |
|---|---|---|
| Different privileges for device administrators | TACACS+ device groups, access rules and command sets | Sign-in, shell authorization and the commands the device actually permits |
| Separate rules for Wi-Fi and VPN | RADIUS rules by access type and reusable authorization profiles | Whether the device applied the returned VLAN or access control list |
| One place for employees to open internal applications | OIDC or SAML applications in the employee portal | Open the application from the portal and check which account signed in |

## Getting started

The [test results](TESTED.en.md) cover setup with an external Redis service, two fresh installations of rc.1, six TACACS+ loopback cases and policy simulations on the earlier evaluation build. Behavior on real devices depends on the model, firmware and configuration.

For a first installation, use the [Linux x86-64 pre-release](https://github.com/Halocta/halocta-auth/releases/tag/v0.1.0-rc.2) on a clean host. The [component guide](docs/install/INSTALL.en.md) walks through Redis, PostgreSQL and the console. To try a TACACS+ login without a device or database, [run the Go tests](BUILD.en.md).

The original software is licensed under [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md) for the scope and component terms.

I’d love for you to try Halocta Auth. If you hit a bug, [open an issue](https://github.com/Halocta/halocta-auth/issues/new) with the step you reached, what you expected and what happened. I’ll do my best to reproduce and fix it. A follow-up to let me know whether the fix worked would help too.

If everything worked, [sharing your device model and firmware](PILOT.en.md) can help the next person with the same setup. For anything sensitive, read the [security reporting guidance](HELP.en.md) first.
