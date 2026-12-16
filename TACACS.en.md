# One TACACS+ rule, four checks

[简体中文](TACACS.md) · [Installation](START.en.md) · [Troubleshooting](HELP.en.md)

An on-call engineer needs read access to one switch. How can you tell whether the same rule grants access elsewhere? Keep the rule fixed, then change the user and the device one at a time.

## Establish the default decision

In a clean v0.1.0 console, open **Policy → Policy simulation**, choose TACACS+, enter `lab-reader` and NAS IP `192.0.2.15`, then select **Run simulation**. With no rules, expect **Simulation · Deny** and **No rules evaluated**. A password reset will not help here. Simulation does not validate credentials.

![The default decision with no rules configured](images/tacacs-en.png)

## Permit one user on one device

1. In the user directory create local network users `lab-reader` and `lab-other` so they are available in the rule editor. Use dedicated test accounts.
2. Under **Network Resources → Network Devices**, register two lab devices on the same platform, `lab-switch` at `192.0.2.15` and `lab-switch-b` at `192.0.2.16`. Enable TACACS+ and use a different lab-only shared secret for each. For live testing use the source IP the authentication node actually sees. It may differ from the management address.
3. In **Policy → Access Rules**, create an allow rule named `lab-readonly`. Select TACACS+ and choose only `lab-reader` as the username. For this simulation select **Device platform → Cross-platform**, change **Target devices** to **Selected devices**, and check only `lab-switch`. Use **Shell authorization source → Built-in** and select `readonly`. Save and enable the rule. Check higher-priority rules first. Before live testing verify the platform-specific profile and device behavior separately.
4. Return to the simulator. Use the allowed result in row two as your baseline. Change only the user for row three. Restore that user before changing only the device for row four. Check both the decision and the rule.

| Username | NAS IP | Lab result |
|---|---|---|
| lab-reader | 192.0.2.15 | Denied before adding the rule |
| lab-reader | 192.0.2.15 | Allowed by lab-readonly after adding the rule |
| lab-other | 192.0.2.15 | Denied |
| lab-reader | 192.0.2.16 | Denied |

![The specified user and device match the allow rule](images/allowed-en.png)

All four decisions were checked in an isolated lab. Both local users, both lab devices and one rule were created through the management API, with results checked in the browser and policy test endpoint. The addresses are reserved for examples. A username can match even if it has no usable password.

## Why can a valid password still lead to a denied session?

We ran a separate TCP loopback test using the TACACS+ service from the v0.1.0 offline package. The client and service ran on the same isolated host. Both accounts were valid, but only lab-reader matched the allow rule. ASCII and PAP produced the same results in three runs each.

| Input | Authentication | Shell session authorization |
|---|---|---|
| lab-reader, correct password | PASS | PASS_ADD with priv-lvl=1 |
| lab-other, correct password | PASS | FAIL |
| lab-reader, incorrect password | FAIL | Client sent no authorization request |

For the second row, check authorization and the matched rule before resetting a password. In the third row the client stopped after the failed login, so no authorization event was expected. These six runs verified service responses. How a particular device applies them still requires a device test.

## Verify a real device login

The following checklist requires a physical or virtual test device. No physical device was connected for this lab. Keep an existing session open and verify out-of-band access and a working local recovery account before changing device settings.

1. Verify both test accounts are active. Update the example address, secret and profile for the lab device.
2. In node management, confirm that the target node is running TACACS+. Check that only the designated test devices can reach its listener, normally TCP 49. Confirm that the shared secret matches on both ends.
3. Configure login authentication and shell session authorization separately, following the documentation for the device model and firmware. Open a new session. In the log center, filter the authentication log by TACACS+, then open **TACACS+ Authorization Log**.
4. Match the username, request source and time. Confirm the expected privileges for the first user and denial of those session privileges for the other user. A device that only sends authentication requests may show successful login checks without authorization events. Command authorization and accounting also require separate requests from the device.

If you see unexpected access, excessive privileges or missing authorization events, stop the change. Keep the original session open, restore the prior configuration and verify the original login method.

Record the device as tested only after verifying actual login, session authorization and effective privileges on the device.
