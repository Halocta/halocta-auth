package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

// SaveDevice keeps a device and its addresses as one thing, as the
// PostgreSQL store does: the device's entries are replaced whole, an entry
// that moved into the device's own is followed by the policies naming it.
func (m *memStore) SaveDevice(_ context.Context, entries []model.Device, moved string, expected *int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expected != nil && *expected != m.version {
		return store.ErrDeviceChanged
	}
	device := entries[0]
	var kept []model.Device
	for _, existing := range m.cfg.Devices {
		if existing.Name == device.Name && expected == nil {
			return store.ErrDeviceExists
		}
		if existing.Name != device.Name && existing.ParentDevice != device.Name {
			kept = append(kept, existing)
		}
	}
	m.cfg.Devices = append(kept, entries...)
	if moved != "" {
		for i := range m.cfg.Policies {
			match := &m.cfg.Policies[i].Match
			match.Devices = renameTest(match.Devices, moved, device.Name)
			match.TacacsDevices = renameTest(match.TacacsDevices, moved, device.Name)
			for j := range match.Rules {
				if match.Rules[j].Field == "devices" {
					match.Rules[j].Values = renameTest(match.Rules[j].Values, moved, device.Name)
				}
			}
		}
	}
	m.version++
	return nil
}

func renameTest(values []string, from, to string) []string {
	var out []string
	for _, v := range values {
		if v == from {
			v = to
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// racingStore lets another change land between a save's reading the device
// and writing it.
type racingStore struct {
	*memStore
	race bool
}

func (r *racingStore) LoadConfig(ctx context.Context) (model.Config, int64, error) {
	cfg, version, err := r.memStore.LoadConfig(ctx)
	if r.race {
		r.race = false
		r.memStore.mu.Lock()
		r.memStore.version++
		r.memStore.mu.Unlock()
	}
	return cfg, version, err
}

// devicesOf is the inventory as the list gives it: name to the whole view.
func devicesOf(t *testing.T, ts *httptest.Server, token string) map[string]deviceView {
	t.Helper()
	code, body := call(t, ts, http.MethodGet, "/v1/devices", token, "")
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	var listed struct {
		Devices []deviceView `json:"devices"`
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatal(err)
	}
	out := map[string]deviceView{}
	for _, d := range listed.Devices {
		out[d.IP] = d
	}
	return out
}

// A device is saved with all of its addresses at once, and each address
// keeps its own protocols, description and keys.
func TestDeviceSavedWhole(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	send := func(method, path, body string, want int) string {
		t.Helper()
		code, resp := call(t, ts, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, code, want, resp)
		}
		return resp
	}
	fw := func(addresses string) string {
		return `{"name":"FW-01","site":"hq","vendor":"fortinet","groups":["edge"],"addresses":[` + addresses + `]}`
	}
	office := `{"ip":"192.0.2.20","auth_protocols":["radius"],"radius_secret":"fw-radius","address_description":"  办公网 VDOM  ","vdom":"office"}`
	ops := `{"ip":"192.0.2.21","auth_protocols":["tacacs"],"tacacs_key":"fw-tacacs","address_description":"运维 VRF"}`
	body := send("POST", "/v1/devices", fw(office+","+ops), 201)
	if strings.Contains(body, "fw-radius") || strings.Contains(body, "fw-tacacs") {
		t.Fatal("a secret is spoken back")
	}
	got := devicesOf(t, ts, token)
	if len(got) != 2 {
		t.Fatalf("entries after saving: %d, want 2", len(got))
	}
	first, second := got["192.0.2.20"], got["192.0.2.21"]
	if first.Name != "FW-01" || first.ParentDevice != "" || !first.RADIUSSet || first.TACACSSet || first.AddressDescription != "办公网 VDOM" || first.VDOM != "office" {
		t.Errorf("first address: %+v", first)
	}
	if second.Name != "FW-01@192.0.2.21" || second.ParentDevice != "FW-01" || !second.TACACSSet || second.RADIUSSet {
		t.Errorf("second address: %+v", second)
	}
	if second.Site != "hq" || second.Vendor != "fortinet" || !slices.Equal(second.Groups, []string{"edge"}) || second.AddressDescription != "运维 VRF" || !slices.Equal(second.AuthProtocols, []string{"tacacs"}) {
		t.Errorf("second address does not belong to the device: %+v", second)
	}

	path := "/v1/devices/" + url.PathEscape("FW-01")
	// What cannot be kept is refused whole, naming the address, and the
	// device stands as it did.
	before := devicesOf(t, ts, token)
	for _, tc := range []struct{ addresses, want, address string }{
		{``, `a device needs at least one authentication address`, ``},
		{`{"ip":"192.0.2.999","auth_protocols":["radius"]}`, `address or CIDR`, `192.0.2.999`},
		{`{"ip":"192.0.2.30","auth_protocols":[]}`, `at least one`, `192.0.2.30`},
		{`{"ip":"192.0.2.30","auth_protocols":["radius"]}`, `requires a shared secret`, `192.0.2.30`},
		{`{"ip":"192.0.2.30","auth_protocols":["radius","radius"],"radius_secret":"x"}`, `duplicate authentication protocol`, `192.0.2.30`},
		{`{"ip":"192.0.2.30/24","auth_protocols":["tacacs"],"tacacs_key":"k"},{"ip":"192.0.2.30/24","auth_protocols":["tacacs"],"tacacs_key":"k"}`, `entered twice`, `192.0.2.30/24`},
		{`{"name":"elsewhere","ip":"192.0.2.30","auth_protocols":["radius"],"radius_secret":"x"}`, `does not name an entry of this device`, `192.0.2.30`},
		{`{"name":"FW-01","ip":"192.0.2.30/24"},{"name":"FW-01","ip":"192.0.2.31"}`, `own address is entered twice`, `192.0.2.31`},
		{`{"name":"FW-01@192.0.2.21","ip":"192.0.2.21"},{"name":"FW-01@192.0.2.21","ip":"192.0.2.22"}`, `does not name an entry of this device`, `192.0.2.22`},
	} {
		code, resp := call(t, ts, "PUT", path, token, fw(tc.addresses))
		var fault struct {
			Error   string `json:"error"`
			Address string `json:"address"`
		}
		if err := json.Unmarshal([]byte(resp), &fault); err != nil || code != http.StatusBadRequest || !strings.Contains(fault.Error, tc.want) || fault.Address != tc.address {
			t.Errorf("%s: %d %q, want 400 %q at %q", tc.addresses, code, resp, tc.want, tc.address)
		}
	}
	// Another device's address is not this one's to take.
	send("POST", "/v1/devices", `{"name":"lab","site":"hq","ip":"192.0.2.50","auth_protocols":["radius"],"radius_secret":"lab"}`, 201)
	code, resp := call(t, ts, "PUT", path, token, fw(`{"name":"FW-01","ip":"192.0.2.50"}`))
	if code != http.StatusConflict || !strings.Contains(resp, `"address":"192.0.2.50"`) || !strings.Contains(resp, "already registered") {
		t.Errorf("another device's address: %d %s", code, resp)
	}
	if after := devicesOf(t, ts, token); len(after) != len(before)+1 || after["192.0.2.21"].TACACSSet != true || after["192.0.2.20"].AddressDescription != "办公网 VDOM" {
		t.Fatalf("a refused save changed the device: %d entries", len(after))
	}

	// Said again with one address's description changed: the keys are not
	// asked for, and the other address is not touched.
	send("PUT", path, fw(`{"name":"FW-01","ip":"192.0.2.20","address_description":"办公网 VDOM · 主用"},{"name":"FW-01@192.0.2.21","ip":"192.0.2.21"}`), 200)
	got = devicesOf(t, ts, token)
	if a := got["192.0.2.20"]; !a.RADIUSSet || a.AddressDescription != "办公网 VDOM · 主用" || a.VDOM != "office" || !slices.Equal(a.AuthProtocols, []string{"radius"}) {
		t.Errorf("first address after its description changed: %+v", a)
	}
	if a := got["192.0.2.21"]; a.Name != "FW-01@192.0.2.21" || !a.TACACSSet || a.RADIUSSet || a.AddressDescription != "运维 VRF" || !slices.Equal(a.AuthProtocols, []string{"tacacs"}) {
		t.Errorf("the other address changed: %+v", a)
	}
	// A third address, IPv6, serving both.
	send("PUT", path, fw(`{"name":"FW-01","ip":"192.0.2.20"},{"name":"FW-01@192.0.2.21","ip":"192.0.2.21"},{"ip":"2001:db8::20","auth_protocols":["radius","tacacs"],"radius_secret":"v6-radius","tacacs_key":"v6-tacacs"}`), 200)
	if a := devicesOf(t, ts, token)["2001:db8::20"]; a.Name != "FW-01@2001:db8::20" || !a.RADIUSSet || !a.TACACSSet || a.ParentDevice != "FW-01" {
		t.Errorf("IPv6 address: %+v", a)
	}
	// The address edited in place keeps the name of its entry, so what is
	// named after it stands.
	send("PUT", path, fw(`{"name":"FW-01","ip":"192.0.2.20"},{"name":"FW-01@192.0.2.21","ip":"192.0.2.29"},{"name":"FW-01@2001:db8::20","ip":"2001:db8::20"}`), 200)
	got = devicesOf(t, ts, token)
	if a, ok := got["192.0.2.29"]; !ok || a.Name != "FW-01@192.0.2.21" || !a.TACACSSet || a.AddressDescription != "运维 VRF" {
		t.Errorf("address edited in place: %+v", a)
	}
	// One address removed: only it.
	send("PUT", path, fw(`{"name":"FW-01","ip":"192.0.2.20"},{"name":"FW-01@192.0.2.21","ip":"192.0.2.29"}`), 200)
	if got = devicesOf(t, ts, token); len(got) != 3 || got["192.0.2.20"].RADIUSSet != true || got["192.0.2.29"].TACACSSet != true {
		t.Fatalf("after removing one address: %d entries", len(got))
	}

	// The device's own address removed: the device keeps its name, and
	// the address left stands in its place with all that was its own.
	send("POST", "/v1/policies", `{"name":"ops-only","priority":5,"enabled":true,"allow":true,"match":{"rules":[{"field":"devices","values":["FW-01@192.0.2.21"]}],"logic":"1"},"outputs":{}}`, 201)
	send("POST", "/v1/policies", `{"name":"named-before","priority":6,"enabled":true,"allow":true,"match":{"devices":["FW-01@192.0.2.21"],"protocol":"tacacs"},"outputs":{}}`, 201)
	send("PUT", path, fw(`{"name":"FW-01@192.0.2.21","ip":"192.0.2.29"}`), 200)
	got = devicesOf(t, ts, token)
	if len(got) != 2 {
		t.Fatalf("after the device's own address was removed: %d entries", len(got))
	}
	a := got["192.0.2.29"]
	if a.Name != "FW-01" || a.ParentDevice != "" || !a.TACACSSet || a.RADIUSSet || a.AddressDescription != "运维 VRF" || !slices.Equal(a.AuthProtocols, []string{"tacacs"}) || a.Site != "hq" || a.Vendor != "fortinet" || !slices.Equal(a.Groups, []string{"edge"}) {
		t.Errorf("the address left did not stand in the device's own place: %+v", a)
	}
	ms.mu.Lock()
	policies := append([]model.Policy(nil), ms.cfg.Policies...)
	ms.mu.Unlock()
	for _, p := range policies {
		switch p.Name {
		case "ops-only":
			if len(p.Match.Rules) != 1 || !slices.Equal(p.Match.Rules[0].Values, []string{"FW-01"}) || p.Match.Logic != "1" {
				t.Errorf("policy citing the entry by rule: %+v", p.Match)
			}
		case "named-before":
			if !slices.Equal(p.Match.Devices, []string{"FW-01"}) || p.Match.Protocol != "tacacs" {
				t.Errorf("policy citing the entry as stored before: %+v", p.Match)
			}
		}
	}

	// A device that stood before, with one address and no protocols
	// spoken for, keeps them unspoken for: its ways do not change by
	// being looked at.
	send("POST", "/v1/devices", `{"name":"legacy","site":"hq","ip":"10.9.0.0/16","tacacs_key":"old-key"}`, 201)
	send("PUT", "/v1/devices/legacy", `{"name":"legacy","addresses":[{"name":"legacy","ip":"10.9.0.0/16","address_description":"old range"}]}`, 200)
	if a := devicesOf(t, ts, token)["10.9.0.0/16"]; a.AuthProtocols != nil || !a.TACACSSet || a.AddressDescription != "old range" {
		t.Errorf("a device from before changed its protocols: %+v", a)
	}
	// Speaking for them then is the change.
	send("PUT", "/v1/devices/legacy", `{"name":"legacy","addresses":[{"name":"legacy","ip":"10.9.0.0/16","auth_protocols":["tacacs"]}]}`, 200)
	if a := devicesOf(t, ts, token)["10.9.0.0/16"]; !slices.Equal(a.AuthProtocols, []string{"tacacs"}) {
		t.Errorf("protocols spoken for were not kept: %+v", a)
	}

	// Another administrator's change in between — after this save read the
	// device, before it was written: nothing is written over it.
	racing := &racingStore{memStore: ms, race: true}
	raced := httptest.NewServer(NewServer(racing, time.Hour, nil).Handler())
	defer raced.Close()
	code, resp = call(t, raced, "PUT", path, token, fw(`{"name":"FW-01","ip":"192.0.2.99","auth_protocols":["radius"],"radius_secret":"new"}`))
	if code != http.StatusConflict || !strings.Contains(resp, "configuration changed") || devicesOf(t, ts, token)["192.0.2.29"].Name != "FW-01" {
		t.Errorf("a save over another change: %d %s", code, resp)
	}

	// The device goes with its addresses.
	send("DELETE", path, "", 204)
	got = devicesOf(t, ts, token)
	if _, there := got["192.0.2.29"]; there || len(got) != 2 {
		t.Fatalf("after deleting the device: %d entries", len(got))
	}
}
