# Halocta Auth troubleshooting and feedback

[简体中文](HELP.md) · [Back to the lab](TACACS.en.md)

| Symptom | First check |
|---|---|
| Checksum passes but the expected directory is missing | Match the version, archive root and installation guide. Do not overwrite an installation or rename the directory to proceed. |
| Console does not open | The local lab uses loopback. Check the browser host, installer URL, port and certificate. |
| There are no network users after setup | The first administrator manages the console. Create a network test user and a narrowly scoped rule. |
| Simulation allows the user but no login event appears | Check node activation, listener, network path, shared secret and actual request source. Simulation sends no login request. |
| Password is accepted but the device session fails | Check session authorization events at the same time. Verify that the device requested authorization, then inspect the matched rule and shell profile. |
| Authentication succeeds but Wi-Fi access fails | Verify authorization, the VLAN or ACL applied by the device, and client addressing separately. Session records depend on device reporting. |

## How to report a result

[Check existing issues](https://github.com/Halocta/halocta-auth/issues) first. If someone has reported the same behavior, add your version and steps there. Otherwise, [open a new issue](https://github.com/Halocta/halocta-auth/issues/new).

The step that failed, what you expected and what happened are enough to start. Add details from the table where relevant. Skip anything you haven’t tested.

| Field | Include |
|---|---|
| Build and environment | Build ID or first 12 checksum characters, package type, OS version, fresh install or upgrade |
| Test type | Installation only, simulation, loopback, virtual appliance or physical device |
| Device and scenario | Vendor, model, firmware, deployment mode and authentication method, if applicable |
| Last completed step | Whether you completed it independently and where you needed help |
| Reproduction | Minimum steps, expected and actual results, frequency |
| Authentication and authorization | Separate password verification, session authorization and effective privileges. Include one allow and one denial |
| Retest | Date, build and whether the same steps reproduce the problem |

**Keep security reports out of Issues.** If you see unexpected access, excess privileges or data exposure, stop testing. Check the repository Security tab for “Report a vulnerability”. If unavailable, wait for a verified private channel before sharing details. Never send enrollment QR codes, phone responses, one-time codes, passwords, shared secrets, tokens, private keys, production addresses, complete configurations, raw logs or personal information.
