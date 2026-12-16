package tacacs

import (
	"fmt"
	"slices"
	"strings"
)

// NXOSArgs is what an NX-OS session is told it is. As a rule
// network-operator at level 5: NX-OS exempts network-admin (priv-lvl 15)
// from TACACS+ command authorization — a denied command still runs
// (verified live: an authorization deny for "reload" did not stop the
// switch from rebooting). With network-operator every EXEC command goes
// through TACACS+, so the command set is the single authority for them
// (the same model ISE uses for NX-OS).
//
// NX-OS judges its configuration commands by role alone, and never asks
// about them (verified live on a Nexus 9000v: "interface Ethernet1/1" and
// "tacacs-server host" are refused for the operator role without a
// request). A profile whose account has to configure what that role keeps
// from it asks for the other role with the arg nxos-role=network-admin —
// full power on NX-OS, for an account that is the platform's own.
func NXOSArgs(extra []string) []string {
	if slices.Contains(extra, "nxos-role=network-admin") {
		return []string{"priv-lvl=15", "cisco-av-pair=shell:roles=\"network-admin\""}
	}
	return []string{"priv-lvl=5", "cisco-av-pair=shell:roles=\"network-operator\""}
}

// ShellArgs renders the shell authorization reply for the device's
// platform: Cisco uses priv-lvl, Huawei uses shell:roles, Juniper uses
// local-user-class.
func ShellArgs(vendor string, privLvl int, extra []string) []string {
	var args []string
	switch vendor {
	// ─── Cisco family (5 platforms, av-pairs differ) ───
	case "", "cisco":
		// Cisco IOS/IOS-XE: standard priv-lvl av-pair.
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
	case "cisco-asa":
		// Cisco ASA: the exec authorization request arrives as
		// "service=shell cmd*"; the privilege level is the only attribute
		// the ASA acts on (verified live on ASA 9.1(5)16).
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
	case "cisco-nxos", "nxos":
		// Cisco NX-OS: the exec authorization request carries
		// cisco-av-pair*shell:roles*; the reply names the role in
		// cisco-av-pair=shell:roles.
		//
		args = append(args, NXOSArgs(extra)...)
	case "cisco-iosxr":
		// Cisco IOS-XR: uses taskgroups instead of priv-lvl.
		taskgroup := "cisco-support"
		if privLvl >= 15 {
			taskgroup = "root-system"
		} else if privLvl >= 3 {
			taskgroup = "sysadmin"
		} else if privLvl >= 1 {
			taskgroup = "operators"
		}
		args = append(args, "taskgroups="+taskgroup)
	case "cisco-sdwan":
		// Cisco SD-WAN vManage: uses user groups.
		group := "viewer"
		if privLvl >= 15 {
			group = "admin"
		}
		args = append(args, "group="+group)

	// ─── Chinese vendors ───
	case "huawei":
		// Huawei VRP: the user level comes from priv-lvl in the exec
		// authorization reply. Verified on a CE6800 (VRPv8 V200R005):
		//   - the switch folds the value: priv-lvl >= 3 becomes level 3,
		//     2 stays 2, 1 stays 1 (15 never becomes "15");
		//   - per-command authorization is OFF until the device enables it
		//     (authorization-scheme <s> / authorization-cmd <level>
		//     hwtacacs). Until then every command is judged locally by
		//     level, so a management-level user is unrestricted;
		//   - the username arrives as "user@domain" (Directory.Canonical
		//     falls back to the part before "@").
		// shell:roles is carried over from the original template and is
		// unverified; priv-lvl is the attribute the switch honours.
		//
		// The level is clamped to 3 so what the authorization log shows
		// matches what the switch actually grants (the fold verified
		// above); a management profile is simply level 3 here.
		if privLvl > 3 {
			privLvl = 3
		}
		role := "guest"
		if privLvl >= 3 {
			role = "admin"
		} else if privLvl >= 1 {
			role = "operator"
		}
		args = append(args, "shell:roles="+role)
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
	case "h3c":
		// H3C Comware: unverified; kept at the documented mapping.
		role := "guest"
		if privLvl >= 15 {
			role = "super-admin"
		} else if privLvl >= 3 {
			role = "admin"
		} else if privLvl >= 1 {
			role = "operator"
		}
		args = append(args, "shell:roles="+role)
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
	case "zte":
		// ZTE: similar to Huawei.
		role := "viewer"
		if privLvl >= 15 {
			role = "administrator"
		} else if privLvl >= 3 {
			role = "operator"
		}
		args = append(args, "shell:roles="+role)
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))

	// ─── Juniper ───
	case "juniper":
		cls := "unauthorized"
		if privLvl >= 15 {
			cls = "super-user"
		} else if privLvl >= 3 {
			cls = "operator"
		} else if privLvl >= 1 {
			cls = "read-only"
		}
		args = append(args, "local-user-class="+cls)

	// ─── Security / Load Balancer vendors ───
	case "paloalto":
		// Palo Alto PAN-OS: admin role mapping.
		role := "superuser"
		if privLvl >= 15 {
			role = "superuser"
		} else if privLvl >= 3 {
			role = "panorama-admin"
		} else if privLvl >= 1 {
			role = "read-only"
		}
		args = append(args, "admin-role="+role)
	case "f5":
		// F5 BIG-IP: maps priv-lvl to BIG-IP user roles.
		// 15=Administrator, 10-14=Manager, 5-9=Operator, 0-4=Guest
		role := "guest"
		if privLvl >= 15 {
			role = "administrator"
		} else if privLvl >= 10 {
			role = "manager"
		} else if privLvl >= 5 {
			role = "operator"
		}
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
		args = append(args, "F5-LTM-User-Role="+role)

	// ─── Campus / Data Center switching ───
	case "arista":
		// Arista EOS: standard priv-lvl, plus role at 15.
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
		if privLvl >= 15 {
			args = append(args, "network-admin")
		}
	case "aruba", "hpe":
		role := "guest"
		if privLvl >= 15 {
			role = "administrators"
		} else if privLvl >= 1 {
			role = "operators"
		}
		args = append(args, "aruba-role="+role)
	case "aruba-cx":
		// ArubaOS-CX: newer platform with different role names.
		role := "guest"
		if privLvl >= 15 {
			role = "administrators"
		} else if privLvl >= 3 {
			role = "operators"
		}
		args = append(args, "role="+role)
	case "ruckus", "brocade":
		// Ruckus/Brocade ICX (FastIron): standard priv-lvl.
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
	case "extreme":
		// Extreme EXOS/SLX: role-based.
		role := "user"
		if privLvl >= 15 {
			role = "administrator"
		}
		args = append(args, "role="+role)
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))

	// ─── Carrier / Service Provider ───
	case "nokia":
		// Nokia SR OS: profile-based.
		profile := "default-sd-user"
		if privLvl >= 15 {
			profile = "administrative"
		}
		args = append(args, "default-user-profile="+profile)

	// ─── Other ───
	case "mikrotik":
		// MikroTik RouterOS: group mapping.
		group := "read"
		if privLvl >= 15 {
			group = "full"
		} else if privLvl >= 3 {
			group = "write"
		}
		args = append(args, "group="+group)
	case "citrix":
		// Citrix ADC: privilege mapping.
		priv := "readonly"
		if privLvl >= 15 {
			priv = "superuser"
		}
		args = append(args, "citrix-priv="+priv)

	default:
		// Unknown vendor: fall back to standard Cisco-compatible priv-lvl,
		// which the majority of TACACS+ implementations understand.
		args = append(args, fmt.Sprintf("priv-lvl=%d", privLvl))
	}
	for _, a := range extra {
		if strings.HasPrefix(a, "nxos-role=") {
			continue // the profile's word to the engine, not to the device
		}
		args = append(args, a)
	}
	return args
}
