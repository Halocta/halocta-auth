package freeradius

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"halocta/internal/model"
)

// TestSecret: how a shared secret is spelled for FreeRADIUS to read it back
// as it is. Each row is what was measured on 3.2.7 (see secret).
func TestSecret(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"plain", "'plain'", true},
		{"it's", `'it\'s'`, true},
		{`a\b`, `'a\b'`, true},
		{`a\${b}`, `'a\${b}'`, true},
		{`p"ass`, `'p"ass'`, true},
		{"a\tb", "'a\tb'", true},
		{`a\'b`, `"a\\'b"`, true},
		{`abc\`, `"abc\\"`, true},
		{`a\'b"c`, `"a\\'b\"c"`, true},
		{`a\'b${c}`, "", false},
		{`abc${x}\`, "", false},
		{"a\nb", "", false},
	}
	for _, tc := range cases {
		got, ok := secret(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("secret(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// TestClients: a client for each device with a secret of its own, in the
// order of the configuration; names FreeRADIUS takes and that are never
// twice; a range in its network form and an IPv6 address under ipv6addr;
// and nothing of what FreeRADIUS would refuse — each case named in the
// problems, and no secret among them.
func TestClientProtocolSelection(t *testing.T) {
	cfg := model.Config{Devices: []model.Device{
		{Name: "wired", IP: "192.0.2.4", RadiusSecret: "wired-key", AuthProtocols: []string{"radius"}},
		{Name: "cli", IP: "192.0.2.5", RadiusSecret: "saved-key", AuthProtocols: []string{"tacacs"}},
	}}
	clients, problems := Clients(cfg)
	if len(problems) != 0 || RadiusClients(cfg) != 1 || !strings.Contains(clients, "192.0.2.4") || strings.Contains(clients, "192.0.2.5") || strings.Contains(clients, "saved-key") {
		t.Fatal("unexpected RADIUS clients for address protocols")
	}
}

func TestClients(t *testing.T) {
	cfg := model.Config{Devices: []model.Device{
		{Name: "core-sw1", IP: "10.1.2.3", RadiusSecret: "core-secret-long-enough"},
		{Name: "branch net", IP: "10.1.2.0/24", RadiusSecret: "branch-secret-long"},
		{Name: "core sw 1", IP: "10.9.8.7", RadiusSecret: "same-name-after-cleaning"},
		{Name: "core_sw_1", IP: "10.9.8.8", RadiusSecret: "twice-the-same-name"},
		{Name: "wan", IP: "2001:db8::1", RadiusSecret: "v6-secret-long-enough"},
		{Name: "lan6", IP: "2001:db8::abcd/64", RadiusSecret: "v6-range-secret-long"},
		{Name: "核心", IP: "192.0.2.10", RadiusSecret: "unicode-name-secret"},
		{Name: "twice", IP: "10.1.2.3", RadiusSecret: "second-entry-same-address"},
		{Name: "bad", IP: "not-an-address", RadiusSecret: "bad-address-secret"},
		{Name: "unwritable", IP: "192.0.2.11", RadiusSecret: "abc${x}\\"},
		{Name: "nokey", IP: "192.0.2.12"},
	}}
	text, problems := Clients(cfg)

	for _, want := range []string{
		"client \"core-sw1\" {\n\tipaddr = 10.1.2.3\n\tsecret = 'core-secret-long-enough'\n}",
		"client \"branch_net\" {\n\tipaddr = 10.1.2.0/24\n\tsecret = 'branch-secret-long'\n}",
		"client \"core_sw_1\" {\n\tipaddr = 10.9.8.7\n", // "core sw 1" and "core_sw_1" clean to one name
		"client \"core_sw_1_2\" {\n\tipaddr = 10.9.8.8\n",
		"client \"wan\" {\n\tipv6addr = 2001:db8::1\n",
		"client \"lan6\" {\n\tipv6addr = 2001:db8::/64\n",
		"client \"device\" {\n\tipaddr = 192.0.2.10\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("clients.conf lacks %q\n%s", want, text)
		}
	}
	if n := strings.Count(text, "client \""); n != 7 {
		t.Errorf("%d clients written, want 7:\n%s", n, text)
	}
	for _, secret := range []string{"second-entry-same-address", "bad-address-secret", "abc${x}"} {
		if strings.Contains(text, secret) {
			t.Errorf("clients.conf holds the secret of a device left out: %q", secret)
		}
	}
	if len(problems) != 3 {
		t.Fatalf("%d problems reported, want 3: %v", len(problems), problems)
	}
	for i, word := range []string{"\"twice\"", "\"bad\"", "\"unwritable\""} {
		if !strings.Contains(problems[i], word) {
			t.Errorf("problem %d does not name the device: %q", i, problems[i])
		}
	}
	if RadiusClients(cfg) != 10 {
		t.Errorf("RadiusClients = %d, want 10 (every device with a secret, written or not)", RadiusClients(cfg))
	}
}

// TestSite checks how the authentication and accounting sections route requests.
func TestSite(t *testing.T) {
	s := Site(false)
	eap, pap, accept := strings.Index(s, "if (EAP-Message)"), strings.Index(s, "rest\n"), strings.Index(s, "accept")
	if eap < 0 || pap < 0 || accept < 0 || !(eap < pap && pap < accept) {
		t.Fatalf("the authorize section does not read EAP first, then the sidecar, then accept:\n%s", s)
	}
	if !strings.Contains(s, "restmschap\n\t\t\t\treject") || !strings.Contains(s, "elsif (MS-CHAP2-Response)") {
		t.Errorf("unsupported challenges must be reported and rejected separately from MS-CHAPv2:\n%s", s)
	}
	if strings.Contains(s, "detail") {
		t.Errorf("the site writes detail files unasked:\n%s", s)
	}
	if !strings.Contains(Site(true), "\t\tdetail\n") {
		t.Errorf("Site(true) does not write the detail files:\n%s", Site(true))
	}
	// A device that sends no NAS-IP-Address is placed where its request came
	// from, in both sections a request passes through — accounting does not
	// go through authorize.
	if n := strings.Count(s, `&NAS-IP-Address := "%{Packet-Src-IP-Address}"`); n != 2 {
		t.Errorf("the source address fills in a missing NAS-IP-Address %d times, want 2 (authorize and accounting)", n)
	}
	if !strings.Contains(s, "if (!NAS-IP-Address || &NAS-IP-Address == 0.0.0.0) {") {
		t.Errorf("a NAS-IP-Address the device did send is overwritten:\n%s", s)
	}
	for _, want := range []string{"Auth-Type eap", "port = 1812", "port = 1813", "accounting {"} {
		if !strings.Contains(s, want) {
			t.Errorf("the site lacks %q", want)
		}
	}
}

// TestRest: the URIs are absolute and the two bridges carry what the sidecar
// reads for their method.
func TestRest(t *testing.T) {
	pap, mschap := Rest("http://127.0.0.1:8481", "rest", "pap"), Rest("http://127.0.0.1:8481", "restmschap", "mschapv2")
	for _, want := range []string{"rest rest {\n", `connect_uri = "http://127.0.0.1:8481"`, "uri = 'http://127.0.0.1:8481/v1/auth/%{%{control:Tmp-String-1}:-pap}'", "uri = 'http://127.0.0.1:8481/v1/acct'"} {
		if !strings.Contains(pap, want) {
			t.Errorf("the pap bridge lacks %q:\n%s", want, pap)
		}
	}
	if !strings.Contains(pap, `"password_hex": "%{hex:User-Password}"`) || !strings.Contains(pap, `"state": "%{hex:State}"`) {
		t.Errorf("the pap bridge does not carry the password:\n%s", pap)
	}
	// A stage each is configured for: PAP is asked in authorize, MS-CHAPv2
	// there and in authenticate, where a PEAP challenge's answer is checked.
	if strings.Count(pap, "/v1/auth/%{%{control:Tmp-String-1}:-pap}'") != 1 || strings.Count(mschap, "/v1/auth'") != 1 || strings.Count(mschap, "/v1/auth/peap-mschapv2'") != 1 {
		t.Fatal("native and tunneled MS-CHAPv2 must reach their respective sidecar endpoints")
	}
	if !strings.Contains(InnerTunnel(), "&NAS-Port-Type !* ANY") || !strings.Contains(InnerTunnel(), "&NAS-Port-Type += &outer.request:NAS-Port-Type") {
		t.Fatal("PEAP must take the port type from the NAS")
	}
	if !strings.Contains(mschap, `"method": "%{%{control:Tmp-String-1}:-mschapv2}"`) || !strings.Contains(mschap, `"%{hex:MS-CHAP2-Response}"`) ||
		!strings.Contains(mschap, `"%{hex:MS-CHAP-Challenge}"`) || strings.Contains(mschap, "User-Password") {
		t.Errorf("the MS-CHAPv2 bridge does not carry the challenge and response as hex:\n%s", mschap)
	}
}

func TestRestAccessAttributes(t *testing.T) {
	for _, attr := range []string{"Service-Type", "Connect-Info", "ASA-ClientType", "ASA-SessionType", "Huawei-Auth-Type", "Aruba-Essid-Name", "Tunnel-Type", "Acct-Session-Id", "NAS-Identifier", "NAS-Port-Id"} {
		for _, method := range []string{"pap", "mschapv2"} {
			bridge := Rest("http://127.0.0.1:8481", "test", method)
			if strings.Count(bridge, attr+"}") != 3 {
				t.Errorf("%s: expected %s in both authentication paths and accounting", method, attr)
			}
		}
		inner := InnerTunnel()
		if strings.Count(inner, "&"+attr+" !* ANY") < 2 || strings.Count(inner, "&"+attr+" += &outer.request:"+attr) < 2 {
			t.Errorf("PEAP and TTLS should replace inner %s with the outer value", attr)
		}
	}
}

// TestStaticWrite: the files go under the output directory with their modes,
// and are left alone when they already hold what would be written.
func TestStaticWrite(t *testing.T) {
	dir := t.TempDir()
	// Derive the expected mode on the same filesystem. Do not change the
	// process umask or loosen permissions on a hardened installation.
	probe := filepath.Join(dir, "mode-probe")
	if err := os.WriteFile(probe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	expected, err := os.Stat(probe)
	if err != nil {
		t.Fatal(err)
	}
	files := Static("http://127.0.0.1:8481", "/etc/raddb/certs", false, false, "")
	names := map[string]bool{}
	for _, f := range files {
		if f.Mode != 0o644 {
			t.Errorf("unexpected requested mode %v for %s", f.Mode, f.Name)
		}
		names[f.Name] = true
		path := filepath.Join(dir, f.Name)
		changed, err := WriteIfChanged(path, f.Mode, f.Body)
		if err != nil || !changed {
			t.Fatalf("first write of %s = %v, %v", f.Name, changed, err)
		}
		if changed, err := WriteIfChanged(path, f.Mode, f.Body); err != nil || changed {
			t.Errorf("second write of %s = %v, %v; want no change", f.Name, changed, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := info.Mode().Perm(), expected.Mode().Perm(); got != want {
			t.Errorf("%s has mode %v, want %v", f.Name, got, want)
		}
	}
	for _, want := range []string{"mods-enabled/rest", "mods-enabled/restmschap", "mods-enabled/eap", "sites-enabled/default", "sites-enabled/inner-tunnel"} {
		if !names[want] {
			t.Errorf("no file %s among %v", want, names)
		}
	}
	if !strings.Contains(files[2].Body, "private_key_file = /etc/raddb/certs/"+ServerKey) ||
		!strings.Contains(files[2].Body, "ca_file = /etc/raddb/certs/"+CACert) {
		t.Errorf("the EAP module does not read its certificate from the directory given:\n%s", files[2].Body)
	}
}

func TestClientCRLTrustContexts(t *testing.T) {
	machine := &model.RadiusMachineTrust{Source: "QA"}
	for _, dir := range []string{"", "/var/lib/test-crls"} {
		files := Static("http://127.0.0.1", "/certs", false, true, dir)
		standard, _ := MachineFiles("/certs", false, true, nil, dir)
		if files[2].Body != standard {
			t.Fatal("standalone and site rendering differ")
		}
		all, _ := MachineFiles("/certs", false, true, machine, dir)
		user, ad, found := strings.Cut(all, "eap eap_machine")
		if !found {
			t.Fatal("missing AD machine module")
		}
		if dir == "" {
			if strings.Contains(all, "check_crl") || strings.Contains(all, "ca_path =") {
				t.Fatal("unexpected CRL requirement for legacy configuration")
			}
			continue
		}
		for trust, config := range map[string]string{"client": user, "machine": ad} {
			for _, directive := range []string{"ca_path = \"" + dir + "/" + trust + "\"", "check_crl = yes", "check_all_crl = yes", "allow_expired_crl = no", "ca_path_reload_interval = 300"} {
				if !strings.Contains(config, directive) {
					t.Errorf("missing %s in %s TLS configuration", directive, trust)
				}
			}
		}
	}
}
