# Halocta Auth device compatibility testing

[简体中文](PILOT.md) · [Test coverage](TESTED.en.md) · [Report template](HELP.en.md)

Will the same rule work the same way on another device or firmware version? If you have a lab device, I’d love to hear about one task you do regularly, what you expected and what the device actually did.

## Pick one scenario

| Your environment | Test | Useful observation |
|---|---|---|
| Switch, router or firewall | Try TACACS+ logins with two valid accounts | Which account got a shell, and which commands could it run? |
| Test SSID or VPN | Check one RADIUS access rule | Which attributes did the server return, and which did the device apply? |
| Linux x86-64 test host | Install the console and simulate a policy | Which steps needed clarification? Could you reproduce the result independently? |

Firmware can change how the same model behaves. Include the model, firmware version and whether the device is physical or virtual. See the [test results](TESTED.en.md) for checks completed so far.

## How to participate

If you have the package, start with the [installation guide](START.en.md) or [TACACS+ lab](TACACS.en.md). If you only tried installation or simulation, the last step you completed is useful too.

1. Use an isolated environment you are authorized to test. Verify local recovery access and keep an existing management session open.
2. Try one expected allow and one expected denial. Record the authentication response, session authorization and actual device behavior separately.
3. Use the [report template](HELP.en.md). If you get stuck, include the last successful step, expected result and what happened. Add any retest to the original report.

If you see unexpected access or data exposure, stop and contact the project privately. Keep vulnerability details, credentials, real addresses, full configurations, raw logs and screenshots containing personal information out of public channels.
