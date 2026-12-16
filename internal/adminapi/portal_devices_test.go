package adminapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
	"halocta/internal/portalingress"
)

func TestDevicePortalPlan(t *testing.T) {
	var plan portalPlan
	var cfg model.Config
	cfg.PortalPage = &model.PortalPage{Brand: "Office <R&D>", Layout: "classic"}
	plan.Origin = "https://guest.example"
	for i, p := range portaldevice.Profiles {
		ip := "192.0.2." + string(rune('1'+i))
		cfg.Devices = append(cfg.Devices, model.Device{IP: ip + "/32", Name: p.Vendor, Vendor: p.Vendor, Site: "global", RadiusSecret: "device-secret"})
		row := portalDevicePlan{ID: p.Vendor, Vendor: p.Vendor, NAS: ip, Device: p.Vendor, Radius: "radius.lan", Mode: "local"}
		if p.Path != "" {
			row.Mode = "external"
			row.ControllerOrigin = "https://" + p.Vendor + ".lan:1003"
		}
		plan.Devices = append(plan.Devices, row)
	}
	files, err := portalFiles(plan, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	var ingress portalingress.Config
	var saved portalPlan
	if json.Unmarshal(files["portal-ingress.json"], &ingress) != nil || len(ingress.Controllers) != 3 ||
		json.Unmarshal(files["device-plan.json"], &saved) != nil || len(saved.Devices) != 7 {
		t.Fatal("unexpected export")
	}
	guide := string(files["README.txt"])
	for i, slug := range []string{"guest", "guest-2", "guest-3"} {
		if ingress.Controllers[i].LoginSlug != slug || saved.Devices[i].LoginSlug != slug ||
			!strings.Contains(guide, plan.Origin+"/portal/"+slug+"/login") || strings.Contains(guide, "/portal/device/") {
			t.Errorf("missing clean login URL for %s", slug)
		}
	}
	if roundtrip, err := portalFiles(saved, cfg, nil); err != nil || !bytes.Equal(roundtrip["portal-ingress.json"], files["portal-ingress.json"]) {
		t.Fatal("public login paths changed on re-export", err)
	}
	saved.Devices[1].LoginSlug = saved.Devices[0].LoginSlug
	if _, err := portalFiles(saved, cfg, nil); err == nil {
		t.Fatal("duplicate public login path accepted")
	}
	for name, data := range files {
		if bytes.Contains(data, []byte("device-secret")) || strings.Contains(name, ".key") {
			t.Error("secret in", name)
		}
	}
	h, err := portalingress.New(ingress, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", plan.Origin+"/portal/device/fortinet/login?magic=test", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Office &lt;R&amp;D&gt;") ||
		!strings.Contains(w.Body.String(), `action="https://fortinet.lan:1003/fgtauth"`) {
		t.Fatal("branding or form target")
	}
	pack := files["halocta.zip"]
	z, err := zip.NewReader(bytes.NewReader(pack), int64(len(pack)))
	if err != nil || len(z.File) != 6 {
		t.Fatal("H3C page pack", err)
	}
	for _, file := range z.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		html := string(b)
		if !strings.Contains(html, "Office &lt;R&amp;D&gt;") {
			t.Error(file.Name)
		}
		switch file.Name {
		case "logon.htm", "logonFail.htm":
			for _, field := range []string{`action="logon.cgi"`, `name="PtUser"`, `name="PtPwd"`, `name="PtButton" value="Logon"`} {
				if !strings.Contains(html, field) {
					t.Error(file.Name, field)
				}
			}
		case "logonSuccess.htm", "online.htm":
			if !strings.Contains(html, `name="PtButton" value="Logoff"`) {
				t.Error(file.Name)
			}
		case "busy.htm", "logoffSuccess.htm":
			if strings.Contains(html, "<form") {
				t.Error(file.Name)
			}
		default:
			t.Error(file.Name)
		}
	}
	plan.Devices = plan.Devices[3:]
	plan.Origin = ""
	if result, err := portalFiles(plan, cfg, nil); err != nil || result["portal-ingress.json"] != nil {
		t.Fatal("device-only mode", err)
	}
}

func TestDevicePortalLoginOrigins(t *testing.T) {
	const shared = "https://shared.example"
	const dedicated = "https://visitors.example:18843"
	cfg := model.Config{
		Portal: &model.PortalSettings{PortalOrigin: "https://unrelated.example"},
		Devices: []model.Device{
			{Name: "a", IP: "192.0.2.1", Vendor: "fortinet", RadiusSecret: "secret-a"},
			{Name: "b", IP: "192.0.2.2", Vendor: "fortinet", RadiusSecret: "secret-b"},
			{Name: "c", IP: "192.0.2.3", Vendor: "fortinet", RadiusSecret: "secret-c"},
		},
	}
	plan := portalPlan{Origin: shared, Devices: []portalDevicePlan{
		{ID: "a", Device: "a", NAS: "192.0.2.1", Mode: "external", LoginSlug: "lobby", LoginOrigin: "https://VISITORS.example:18843", ControllerOrigin: "https://a.example:1003"},
		{ID: "b", Device: "b", NAS: "192.0.2.2", Mode: "external", LoginSlug: "lobby", LoginOrigin: "https://SHARED.example:443", ControllerOrigin: "https://b.example:1003"},
		{ID: "c", Device: "c", NAS: "192.0.2.3", Mode: "external", LoginSlug: "office", LoginOrigin: dedicated, ControllerOrigin: "https://c.example:2067",
			Bridge: &portaldevice.FortiAPBridge{AccessPoints: []string{"192.0.2.13:2067"}, PostPath: "/login", SessionField: "session", ReturnField: "next"}},
	}}
	files, err := portalFiles(plan, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	var saved portalPlan
	if err := json.Unmarshal(files["device-plan.json"], &saved); err != nil || len(saved.Devices) != 3 ||
		saved.Devices[0].LoginOrigin != dedicated || saved.Devices[1].LoginOrigin != "" || saved.Devices[2].LoginOrigin != dedicated ||
		strings.Count(string(files["device-plan.json"]), `"login_origin"`) != 2 {
		t.Fatal("device plan did not retain canonical dedicated origins and omit the shared origin")
	}
	for _, name := range []string{"portal-ingress.json", "portal-ingress-nginx.json"} {
		var ingress portalingress.Config
		if err := json.Unmarshal(files[name], &ingress); err != nil || len(ingress.Controllers) != 3 || len(ingress.PortalOrigins) != 0 {
			t.Fatalf("%s has invalid device-only configuration: %v", name, err)
		}
		for i, controller := range ingress.Controllers {
			if controller.LoginOrigin != saved.Devices[i].LoginOrigin || controller.LoginSlug != saved.Devices[i].LoginSlug {
				t.Errorf("%s controller %d does not match saved plan", name, i)
			}
		}
		h, err := portalingress.New(ingress, nil)
		if err != nil {
			t.Fatal(err)
		}
		for origin, target := range map[string]string{dedicated: "a", shared: "b"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/portal/lobby/login?magic=test", nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `action="https://`+target+`.example:1003/fgtauth"`) {
				t.Errorf("%s on %s did not select the intended controller", name, origin)
			}
		}
	}
	guide := string(files["README.txt"])
	for _, want := range []string{dedicated + "/portal/lobby/login", shared + "/portal/lobby/login", dedicated + "/portal/office/login",
		"认证后返回地址 " + shared + "/portal/network/return", "返回地址字段 next " + dedicated + "/portal/network/return", "nginx/README.txt"} {
		if !strings.Contains(guide, want) {
			t.Errorf("missing %s", want)
		}
	}
	conf := string(files["nginx/portal.conf"])
	if strings.Count(conf, "server_name visitors.example;") != 1 || strings.Count(conf, "listen 18843 ssl;") != 1 ||
		strings.Contains(conf, "unrelated.example") || strings.Count(conf, "proxy_pass http://127.0.0.1:18844;") != 2 ||
		!strings.Contains(string(files["portal-ingress-nginx.json"]), "127.0.0.1:18844") {
		t.Fatal("device virtual hosts omitted, duplicated or conflicting with loopback")
	}
	again, err := portalFiles(saved, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, original := range files {
		if !bytes.Equal(original, again[name]) {
			t.Errorf("%s changed on re-export", name)
		}
	}
	// Different ports on the same DNS name are distinct origins.
	plan.Devices[0].LoginOrigin = shared + ":8443"
	if _, err := portalFiles(plan, cfg, nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "https://SHARED.example:443", "https://A.example:1003", "https://B.example:1003",
		"https://192.0.2.4", "https://localhost", "http://host.example", "https://u@host.example", "https://host.example/login",
		"https://host.example:0", "https://host.example?x", "https://host.example#x", "https://bad.example\n}"} {
		plan.Devices[0].LoginOrigin = bad
		if _, err := portalFiles(plan, cfg, nil); err == nil {
			t.Errorf("accepted conflicting or invalid origin %q", bad)
		}
	}
	plan.Devices = plan.Devices[:1]
	row := &plan.Devices[0]
	row.Mode, row.ControllerOrigin, row.LoginOrigin = "local", "", ""
	if _, err := portalFiles(plan, cfg, nil); err == nil {
		t.Fatal("accepted public path for device-local mode")
	}
	row.LoginSlug, row.LoginOrigin = "", dedicated
	if _, err := portalFiles(plan, cfg, nil); err == nil {
		t.Fatal("accepted public origin for device-local mode")
	}
}

func TestFortiAPBridgePlan(t *testing.T) {
	const nas = "192.0.2.254"
	cfg := model.Config{Devices: []model.Device{{IP: nas + "/32", Name: "guest", Vendor: "fortinet", Site: "global", RadiusSecret: "device-secret"}}}
	b := &portaldevice.FortiAPBridge{AccessPoints: []string{"192.0.2.4:2066"}, CheckOnly: true}
	plan := portalPlan{Origin: "https://guest.example", Devices: []portalDevicePlan{{
		ID: "fortinet-192-0-2-254", LoginSlug: "lobby", Device: "guest", NAS: nas, Vendor: "fortinet", Mode: "external", Bridge: b,
	}}}
	for _, check := range []bool{true, false} {
		if !check {
			b.CheckOnly = false
			b.PostPath = "/login"
			b.SessionField = "session_id"
			if _, err := portalFiles(plan, cfg, nil); err == nil {
				t.Fatal("login permitted without configured origin")
			}
			plan.Devices[0].ControllerOrigin = "https://auth.example:2066"
		}
		files, err := portalFiles(plan, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		var saved portalPlan
		var c portalingress.Config
		if json.Unmarshal(files["device-plan.json"], &saved) != nil || len(saved.Devices) != 1 || saved.Devices[0].Bridge == nil ||
			json.Unmarshal(files["portal-ingress.json"], &c) != nil || len(c.Controllers) != 1 || c.Controllers[0].Bridge == nil {
			t.Fatal("missing bridge settings")
		}
		guide := string(files["README.txt"])
		if saved.Devices[0].LoginSlug != "lobby" || c.Controllers[0].LoginSlug != "lobby" || c.Controllers[0].ID != plan.Devices[0].ID ||
			!strings.Contains(guide, plan.Origin+"/portal/lobby/login") || !strings.Contains(guide, plan.Origin+"/portal/network/return") ||
			strings.Contains(guide, plan.Devices[0].ID) || strings.Contains(guide, "/portal/device/") {
			t.Fatal("incorrect exported bridge URL or inventory ID")
		}
		roundtrip, err := portalFiles(saved, cfg, nil)
		if err != nil || !bytes.Equal(roundtrip["portal-ingress.json"], files["portal-ingress.json"]) ||
			!bytes.Contains(files["README.txt"], []byte("FortiAP")) || bytes.Contains(files["device-plan.json"], []byte("device-secret")) {
			t.Fatal("unexpected exported plan", err)
		}
		h, err := portalingress.New(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/portal/lobby/login", "/portal/device/fortinet-192-0-2-254/login"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", plan.Origin+path+"/Session123?ap_ip=192.0.2.4&ap_port=2066&url=http%3A%2F%2Fexample.org", nil))
			body := w.Body.String()
			if w.Code != 200 || w.Header().Get("Location") != "" || strings.Contains(body, "<form") == check ||
				(!check && (!strings.Contains(body, `action="https://auth.example:2066/login"`) || !strings.Contains(body, `name="session_id" value="Session123"`))) {
				t.Fatal("unexpected bridge page", path, w.Code, check)
			}
		}
	}
	plan.Devices[0].Mode = "local"
	plan.Devices[0].ControllerOrigin = ""
	if _, err := portalFiles(plan, cfg, nil); err == nil {
		t.Fatal("bridge metadata accepted for local login")
	}
}

func TestDevicePortalAccessAndInventory(t *testing.T) {
	ts, _, d := testDelivery(t)
	admin := login(t, ts, "admin", "password1")
	auditor := login(t, ts, "audit", "password1")
	status, profiles := call(t, ts, "GET", "/v1/portal/device-profiles", admin, "")
	if status != 200 || !strings.Contains(profiles, "UniFi") {
		t.Fatal("catalog", status)
	}
	d.mu.Lock()
	d.cfg.Devices[0].Vendor = "fortinet"
	d.cfg.Devices = append(d.cfg.Devices, model.Device{IP: "192.0.2.4/32", Name: "a-HOME1", VDOM: "HOME1", Site: "east", Vendor: "fortinet", ParentDevice: "a", RadiusSecret: "device-secret"})
	d.mu.Unlock()
	path := "/v1/portal/deployment"
	body := `{"origin":"https://guest.example","devices":[{"device":"a-HOME1","vendor":"fortinet","id":"lab","nas":"192.0.2.4","mode":"external","radius":"192.0.2.10","controller_origin":"https://login.example:1003"}]}`
	if status, _ := call(t, ts, "POST", path, auditor, body); status != 403 {
		t.Fatal(status)
	}
	if status, _ := call(t, ts, "POST", path, admin, body); status != 200 {
		t.Fatal(status)
	}
	withSlug := strings.Replace(body, `"id":"lab"`, `"id":"lab","login_slug":"lobby"`, 1)
	if status, _ := call(t, ts, "POST", path, admin, withSlug); status != 200 {
		t.Fatal("custom public login path", status)
	}
	withDomain := strings.Replace(withSlug, `"id":"lab"`, `"id":"lab","login_origin":"https://Reception.example:443"`, 1)
	if status, _ := call(t, ts, "POST", path, admin, withDomain); status != 200 {
		t.Fatal("custom device login domain", status)
	}
	if status, _ := call(t, ts, "POST", path, admin, strings.Replace(body, `"radius":"192.0.2.10",`, "", 1)); status != 200 {
		t.Fatal("external sign-in must not require a RADIUS note", status)
	}
	for _, bad := range []string{
		strings.Replace(withDomain, "Reception.example:443", "LOGIN.example:1003", 1),
		strings.Replace(withDomain, "Reception.example:443", "user@reception.example", 1),
		strings.Replace(withSlug, "lobby", "device", 1), strings.Replace(withSlug, "lobby", "../lobby", 1),
		strings.Replace(body, "a-HOME1", "a", 1), strings.Replace(body, ".2.4", ".2.1", 1),
		strings.Replace(body, "fortinet", "aruba", 1), strings.Replace(body, "external", "local", 1),
		strings.Replace(body, "login.example:1003", "guest.example", 1), strings.Replace(body, "lab", "../out", 1),
		strings.Replace(body, "192.0.2.10", "bad\u0020host", 1),
	} {
		if status, _ := call(t, ts, "POST", path, admin, bad); status != 400 {
			t.Errorf("bad plan status %d", status)
		}
	}
}

func TestDevicePortalPlanUsesRegisteredAddress(t *testing.T) {
	cfg := model.Config{Devices: []model.Device{
		{Name: "branch-fg", IP: "192.0.2.51", Vendor: "fortigate", Site: "branch"},
		{Name: "guest-vdom", ParentDevice: "branch-fg", IP: "192.0.2.52/32", VDOM: "Guest", RadiusSecret: "guest-key"},
	}}
	plan := portalPlan{Devices: []portalDevicePlan{{Device: "guest-vdom", NAS: "192.0.2.52", Mode: "local"}}}
	files, err := portalFiles(plan, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	guide := string(files["README.txt"])
	for _, want := range []string{"FortiGate", "设备 branch-fg", "站点 branch", "VDOM / VRF Guest", "认证源 IP 192.0.2.52", "在设备上核对", "沿用已有的 Halocta 配置", "Restricted to Groups"} {
		if !strings.Contains(guide, want) {
			t.Fatal("missing inventory in guide", want)
		}
	}
	if strings.Contains(guide, "节点地址备注") || strings.Contains(guide, "guest-key") || files["portal-ingress.json"] != nil {
		t.Fatal("local plan contains unexpected settings")
	}
	var saved portalPlan
	if err := json.Unmarshal(files["device-plan.json"], &saved); err != nil || len(saved.Devices) != 1 {
		t.Fatal("invalid plan", err)
	}
	row := saved.Devices[0]
	if row.Radius != "" || row.Vendor != "fortinet" || row.ID != "fortinet-192-0-2-52" {
		t.Fatal("unexpected device plan")
	}
	saved.Devices[0].Radius = "existing-radius.example"
	files, err = portalFiles(saved, cfg, nil)
	if err != nil || !bytes.Contains(files["README.txt"], []byte("节点地址备注 existing-radius.example")) {
		t.Fatal("previous address note lost", err)
	}
	cfg.Devices[1].AuthProtocols = []string{"tacacs"}
	if _, err := portalFiles(plan, cfg, nil); err == nil {
		t.Fatal("TACACS-only source accepted")
	}
}
