package freeradius

import (
	"fmt"
	"path/filepath"

	"halocta/internal/model"
)

// Windows machine profiles send host/<computer> as the outer identity.
// It only selects the EAP instance. Identity and trust come from that
// instance's completed TLS handshake, independent of the outer name.
func MachineFiles(certDir string, detail, ttls bool, m *model.RadiusMachineTrust, crlDir string) (eap, site string) {
	eap, site = EAP(certDir, ttls, crlDir), radiusSite(detail, m != nil)
	if m == nil {
		return
	}
	eap += fmt.Sprintf(`
eap eap_machine {
	default_eap_type = tls
	tls-config tls-ad {
		private_key_file = %s
		certificate_file = %s
		ca_file = %s%s
		tls_min_version = "1.2"
	}
	tls {
		tls = tls-ad
		virtual_server = "check-ad-machine"
	}
}
`, filepath.Join(certDir, ServerKey), filepath.Join(certDir, ServerCert), filepath.Join(certDir, "..", "machine-ca.pem"), clientCRLConfig(crlDir, "machine"))
	site += fmt.Sprintf(`
server check-ad-machine {
	authorize {
		update control {
			&Auth-Type := Accept
		}
	}
	post-auth {
		if (!&TLS-Client-Cert-Subject-Alt-Name-Dns || &TLS-Client-Cert-Subject-Alt-Name-Dns[1]) {
			reject
		}
		update control {
			&Tmp-String-2 := "%s"
		}
		rest
		if (!(ok || updated)) {
			reject
		}
	}
}
`, m.ID())
	return
}
