package adminapi

import (
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestAccessViewPermissionsAndSources(t *testing.T) {
	ts, primary, api := testServer(t)
	admin := login(t, ts, "admin", "password1")
	read := func(token, path string, want int) string {
		t.Helper()
		status, body := call(t, ts, "GET", "/v1/access/"+path, token, "")
		if status != want {
			t.Fatalf("%s: got %d, want %d", path, status, want)
		}
		return body
	}
	read("", "local/configuration", 401)
	read(admin, "observed/configuration", 404)

	secondary := newMemStore(t)
	secondary.cfg.Devices = []model.Device{{Name: "observed-nas", RadiusSecret: "private-radius-key"}}
	secondary.cfg.TacacsProfiles = []model.TacacsProfile{{Name: "operators", EnablePassword: "private-enable-key"}}
	api.ObservedName, api.ObservedStore = "Branch", secondary
	if !strings.Contains(read(admin, "sources", 200), "Branch") || strings.Contains(read(admin, "local/configuration", 200), "observed-nas") {
		t.Fatal("source list or primary configuration differs from expected")
	}
	data := read(admin, "observed/configuration", 200)
	if !strings.Contains(data, "observed-nas") || strings.Contains(data, "private-") || secondary.cfg.TacacsProfiles[0].EnablePassword == "" {
		t.Fatal("secondary response contains wrong data or changed the config")
	}
	read(admin, "observed/authlog?method=mab", 200)
	if secondary.authLogFilter.Method != "mab" || primary.authLogFilter.Method != "" {
		t.Fatal("method filter routed to the wrong data source")
	}
	read(admin, "observed/acct?protocol=tacacs&event=command&q=show", 200)
	if secondary.acctFilter.Q != "show" || primary.acctFilter.Q != "" {
		t.Fatal("accounting search reached the wrong instance")
	}
	read(admin, "observed/users", 404)
	if status, _ := call(t, ts, "POST", "/v1/access/observed/configuration", admin, "{}"); status != 405 {
		t.Fatalf("unexpected write status %d", status)
	}
	primary.mu.Lock()
	account := primary.admins["admin"]
	account.Role = "auditor"
	primary.admins["admin"] = account
	primary.mu.Unlock()
	if strings.Contains(read(admin, "sources", 200), "observed") {
		t.Fatal("auditor could enumerate secondary source")
	}
	read(admin, "observed/configuration", 404)
	read(admin, "observed/acct", 404)
	read(admin, "local/configuration", 200)
}
