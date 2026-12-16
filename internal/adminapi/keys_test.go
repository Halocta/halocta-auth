package adminapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"halocta/internal/compliance"
	"halocta/internal/devmgmt"
	"halocta/internal/model"
	"halocta/internal/store"
)

// keysMem is a store that keeps devices' keys, the accounts to log in to
// them with, and the compliance policy — in memory, on top of the API's
// usual stand-in.
type keysMem struct {
	*memStore
	policy   *compliance.Policy
	profiles map[string]store.ManagementProfile
	activity map[string]store.KeyActivity
}

func newKeysServer(t *testing.T) (*httptest.Server, *keysMem, *Server) {
	t.Helper()
	k := &keysMem{memStore: newMemStore(t), profiles: map[string]store.ManagementProfile{}, activity: map[string]store.KeyActivity{}}
	api := NewServer(k, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	return ts, k, api
}

// change changes one device under the store's lock.
func (k *keysMem) change(name string, fn func(d *model.Device) error) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range k.cfg.Devices {
		if k.cfg.Devices[i].Name == name {
			if err := fn(&k.cfg.Devices[i]); err != nil {
				return err
			}
			k.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (k *keysMem) GetSetting(_ context.Context, section string) (json.RawMessage, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if section != compliance.Section || k.policy == nil {
		return nil, store.ErrNotFound
	}
	return json.Marshal(k.policy)
}

func (k *keysMem) PutSetting(_ context.Context, section string, v json.RawMessage) error {
	if section != compliance.Section {
		return errors.New("unknown section")
	}
	var p compliance.Policy
	if err := json.Unmarshal(v, &p); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.policy = &p
	return nil
}

func (k *keysMem) Profile(_ context.Context, name string) (store.ManagementProfile, error) {
	p, ok := k.profiles[name]
	if !ok {
		return p, store.ErrNotFound
	}
	return p, nil
}

func (k *keysMem) ListProfiles(context.Context) ([]store.ManagementProfile, error) {
	var out []store.ManagementProfile
	for _, p := range k.profiles {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b store.ManagementProfile) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (k *keysMem) UpsertProfile(_ context.Context, m store.ManagementProfile) error {
	if old, ok := k.profiles[m.Name]; ok {
		if m.Password == "" {
			m.Password = old.Password
		}
		if m.EnablePassword == "" {
			m.EnablePassword = old.EnablePassword
		}
	}
	k.profiles[m.Name] = m
	return nil
}

func (k *keysMem) DeleteProfile(_ context.Context, name string) error {
	if _, ok := k.profiles[name]; !ok {
		return store.ErrNotFound
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, d := range k.cfg.Devices {
		if d.Management != nil && d.Management.Profile == name {
			return store.ErrProfileInUse
		}
	}
	delete(k.profiles, name)
	return nil
}

func (k *keysMem) KeyActivity(_ context.Context, since time.Time) (map[string]store.KeyActivity, error) {
	out := map[string]store.KeyActivity{}
	for ip, a := range k.activity {
		if len(a.Servers) > 0 || a.LastCurrent.After(since) || a.LastPrevious.After(since) {
			out[ip] = a
		}
	}
	return out, nil
}

func (k *keysMem) RotateTacacsKey(_ context.Context, name, key string, until time.Time) error {
	return k.change(name, func(d *model.Device) error {
		if d.TacacsKey == "" {
			return store.ErrNotFound
		}
		d.TacacsKeyInfo = &model.KeyInfo{SetAt: time.Now(), Rotation: &model.KeyRotation{Previous: d.TacacsKey, PreviousUntil: until}}
		d.TacacsKey = key
		return nil
	})
}

func (k *keysMem) ClearTacacsPrevious(_ context.Context, name string) error {
	return k.change(name, func(d *model.Device) error {
		if d.TacacsKeyInfo == nil || d.TacacsKeyInfo.Rotation == nil || d.TacacsKeyInfo.Rotation.Previous == "" {
			return store.ErrNotFound
		}
		d.TacacsKeyInfo.Rotation.Previous, d.TacacsKeyInfo.Rotation.PreviousUntil = "", time.Time{}
		return nil
	})
}

func (k *keysMem) TouchTacacsKey(_ context.Context, name string, at time.Time) error {
	return k.change(name, func(d *model.Device) error {
		if d.TacacsKey == "" {
			return store.ErrNotFound
		}
		if d.TacacsKeyInfo == nil {
			d.TacacsKeyInfo = &model.KeyInfo{}
		}
		d.TacacsKeyInfo.SetAt = at
		return nil
	})
}

func (k *keysMem) TacacsKeySeen(_ context.Context, name string, at time.Time) error {
	return k.change(name, func(d *model.Device) error {
		if d.TacacsKeyInfo == nil || d.TacacsKeyInfo.Rotation == nil || d.TacacsKeyInfo.Rotation.Previous == "" {
			return store.ErrNotFound
		}
		if d.TacacsKeyInfo.Rotation.SwitchedAt.IsZero() {
			d.TacacsKeyInfo.Rotation.SwitchedAt = at
		}
		return nil
	})
}

func (k *keysMem) TacacsKeyDeployed(_ context.Context, name string, at time.Time, platform, hostKey string) error {
	return k.change(name, func(d *model.Device) error {
		if d.TacacsKeyInfo == nil || d.TacacsKeyInfo.Rotation == nil {
			return store.ErrNotFound
		}
		r := d.TacacsKeyInfo.Rotation
		if r.SavedAt.IsZero() {
			r.SavedAt = at
		}
		r.Error, r.TriedAt = "", at
		d.Management.HostKey, d.Management.Platform = hostKey, platform
		return nil
	})
}

func (k *keysMem) TacacsKeyDeployFailed(_ context.Context, name string, at time.Time, reason string) error {
	return k.change(name, func(d *model.Device) error {
		if d.TacacsKeyInfo == nil {
			d.TacacsKeyInfo = &model.KeyInfo{}
		}
		if d.TacacsKeyInfo.Rotation == nil {
			d.TacacsKeyInfo.Rotation = &model.KeyRotation{}
		}
		r := d.TacacsKeyInfo.Rotation
		r.Error, r.TriedAt, r.Attempts = reason, at, r.Attempts+1
		return nil
	})
}

func (k *keysMem) SetDeviceServers(_ context.Context, name string, servers []model.DeviceServer) error {
	return k.change(name, func(d *model.Device) error {
		if d.Management == nil {
			d.Management = &model.DeviceManagement{}
		}
		d.Management.Servers = servers
		return nil
	})
}

func (k *keysMem) AcceptHostKey(_ context.Context, name, hostKey string) error {
	return k.change(name, func(d *model.Device) error {
		if d.Management == nil {
			d.Management = &model.DeviceManagement{}
		}
		d.Management.HostKey = hostKey
		return nil
	})
}

func (k *keysMem) device(t *testing.T, name string) model.Device {
	t.Helper()
	cfg, _, _ := k.LoadConfig(context.Background())
	for _, d := range cfg.Devices {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("no device %s", name)
	return model.Device{}
}

// aHostKey is a device's SSH host key as Target.HostKey takes it.
func aHostKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	key := signer.PublicKey()
	return key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
}

// writtenKey stands in for logging in to devices: it notes each key it was
// asked to write and which of the device's servers it went into, and says
// the device took it, and was made to send a login with it.
type writtenKey struct {
	key, user string
	servers   []devmgmt.Server // the device's servers, as found: each with whether it was written into
}

// standIn makes the rotator's logins over devices that each have the
// platform's address for their server — or what servers says for one.
func standIn(api *Server, fail map[string]error, servers map[string][]string) func() []writtenKey {
	var mu sync.Mutex
	var writes []writtenKey
	api.rotator.Change = func(_ context.Context, t devmgmt.Target, _ devmgmt.Platform, ours devmgmt.Ours, key string) (devmgmt.Report, error) {
		if err := fail[t.Address]; err != nil {
			return devmgmt.Report{}, err
		}
		found := servers[t.Address]
		if len(found) == 0 {
			found = []string{"198.51.100.7"}
		}
		var rep devmgmt.Report
		rep.Platform, rep.HostKey = devmgmt.IOS, "ssh-rsa AAAA"
		for _, a := range found {
			mine := ours(found, a)
			rep.Servers = append(rep.Servers, devmgmt.Server{Address: a, Ours: mine})
			if mine {
				rep.Entries++
			}
		}
		if rep.Entries == 0 {
			return rep, devmgmt.ErrNoEntry
		}
		mu.Lock()
		writes = append(writes, writtenKey{key: key, user: t.User, servers: rep.Servers})
		mu.Unlock()
		rep.Saved, rep.Probed = true, true
		return rep, nil
	}
	return func() []writtenKey {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(writes)
	}
}

// TestDeviceKeyIsChangedWithoutAGap: a device given a new key keeps the
// old one accepted beside it for a while, so that the device can be moved
// over; the old one is dropped when an administrator says the device is
// over. No answer ever carries a key.
func TestDeviceKeyIsChangedWithoutAGap(t *testing.T) {
	ts, k, _ := newKeysServer(t)
	admin := login(t, ts, "admin", "password1")

	code, body := call(t, ts, http.MethodPost, "/v1/devices", admin, `{"name":"sw1","site":"hq","ip":"10.0.0.1","tacacs_key":"k-one"}`)
	if code != 201 || !strings.Contains(body, `"tacacs_key_set":true`) || !strings.Contains(body, `"tacacs_key_set_at":"`) ||
		strings.Contains(body, `"tacacs_key_previous_held":true`) || strings.Contains(body, "k-one") {
		t.Fatalf("create = %d %s", code, body)
	}
	before := time.Now()
	code, body = call(t, ts, http.MethodPut, "/v1/devices/sw1", admin, `{"name":"sw1","ip":"10.0.0.1","tacacs_key":"k-two"}`)
	if code != 200 || !strings.Contains(body, `"tacacs_key_previous_held":true`) || strings.Contains(body, "k-one") || strings.Contains(body, "k-two") {
		t.Fatalf("a new key = %d %s", code, body)
	}
	d := k.device(t, "sw1")
	until := d.TacacsKeyInfo.Rotation.PreviousUntil
	if d.TacacsKey != "k-two" || d.TacacsKeyInfo.Rotation.Previous != "k-one" {
		t.Errorf("stored = key %q with %+v before it", d.TacacsKey, d.TacacsKeyInfo.Rotation)
	}
	// Without the compliance module the old key lasts two weeks, and no
	// longer: nothing is left to end it.
	if until.Before(before.Add(14*24*time.Hour-time.Minute)) || until.After(before.Add(14*24*time.Hour+time.Minute)) {
		t.Errorf("the old key is held until %v, want two weeks", until)
	}
	// The same key again is no change: the one before it stays the one
	// before, not this one.
	if code, _ := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin, `{"name":"sw1","ip":"10.0.0.1","tacacs_key":"k-two"}`); code != 200 {
		t.Fatalf("same key = %d", code)
	}
	if d := k.device(t, "sw1"); d.TacacsKeyInfo.Rotation.Previous != "k-one" {
		t.Errorf("saving the same key opened a change: %+v", d.TacacsKeyInfo.Rotation)
	}
	// An edit that sends no key keeps everything there is — the groups too;
	// only an empty list clears them.
	if code, _ := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin, `{"name":"sw1","ip":"10.0.0.1","groups":["lab"]}`); code != 200 {
		t.Fatalf("setting the groups = %d", code)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin, `{"name":"sw1","ip":"10.0.0.9"}`); code != 200 ||
		!strings.Contains(body, `"tacacs_key_previous_held":true`) || !strings.Contains(body, `"groups":["lab"]`) {
		t.Fatalf("an edit without a key or the groups = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin, `{"name":"sw1","ip":"10.0.0.9","groups":[]}`); code != 200 ||
		strings.Contains(body, `"groups":["lab"]`) {
		t.Errorf("an empty list of groups = %d %s, want them cleared", code, body)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin, `{"name":"sw1","ip":"10.0.0.1","groups":["lab"]}`); code != 200 {
		t.Fatalf("the groups back = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/devices/sw1/keys/tacacs/previous", admin, ""); code != 204 {
		t.Errorf("dropping the old key = %d, want 204", code)
	}
	if d := k.device(t, "sw1"); d.TacacsKeyInfo.Rotation.Previous != "" || d.TacacsKey != "k-two" {
		t.Errorf("after it was dropped = %+v", d.TacacsKeyInfo)
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/devices/sw1/keys/tacacs/previous", admin, ""); code != 404 {
		t.Errorf("dropping what is not held = %d, want 404", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/nope/keys/tacacs/date", admin, ""); code != 404 {
		t.Errorf("dating a device there is not = %d, want 404", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/sw1/keys/tacacs/date", admin, ""); code != 200 {
		t.Errorf("dating the key = %d", code)
	}

	// A key to give, made by the platform.
	code, body = call(t, ts, http.MethodPost, "/v1/keys/generate", admin, "")
	var made struct {
		Key string `json:"key"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &made) != nil || len(made.Key) != 24 {
		t.Errorf("generate = %d %s", code, body)
	}

	// An account there is not is not accepted.
	if code, body := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin,
		`{"name":"sw1","ip":"10.0.0.9","management":{"profile":"nope"}}`); code != 400 || !strings.Contains(body, "no such management profile") {
		t.Errorf("an unknown profile = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin,
		`{"name":"sw1","ip":"10.0.0.9","management":{"profile":"","platform":"junos"}}`); code != 400 {
		t.Errorf("an unknown platform = %d, want 400", code)
	}
	// A RADIUS secret is dated when it is set, and nothing more: RADIUS
	// takes one secret per device.
	if code, body := call(t, ts, http.MethodPut, "/v1/devices/sw1", admin,
		`{"name":"sw1","ip":"10.0.0.9","radius_secret":"r-one"}`); code != 200 ||
		!strings.Contains(body, `"radius_secret_set":true`) || !strings.Contains(body, `"radius_secret_set_at":"`) || strings.Contains(body, "r-one") {
		t.Errorf("a RADIUS secret = %d %s", code, body)
	}
}

// TestManagementProfiles: the accounts the platform logs in to devices
// with are write-only; one a device names cannot be deleted; and the
// login test says what it finds, keeping a device's SSH host key only as
// the device is set — and a changed one only when told to accept it.
func TestManagementProfiles(t *testing.T) {
	ts, k, api := newKeysServer(t)
	admin := login(t, ts, "admin", "password1")

	if code, _ := call(t, ts, http.MethodPost, "/v1/management-profiles", admin, `{"name":"ops","username":"svc"}`); code != 400 {
		t.Errorf("a profile without a password = %d, want 400", code)
	}
	code, body := call(t, ts, http.MethodPost, "/v1/management-profiles", admin,
		`{"name":"ops","username":"svc","password":"long-password","enable_password":"enable-one"}`)
	if code != 201 || !strings.Contains(body, `"password_set":true`) || !strings.Contains(body, `"enable_password_set":true`) ||
		strings.Contains(body, "long-password") || strings.Contains(body, "enable-one") {
		t.Fatalf("create = %d %s", code, body)
	}
	// Edited without its passwords, it keeps them.
	if code, _ := call(t, ts, http.MethodPost, "/v1/management-profiles", admin, `{"name":"ops","username":"svc2"}`); code != 200 {
		t.Fatalf("edit = %d", code)
	}
	if p, _ := k.Profile(context.Background(), "ops"); p.Username != "svc2" || p.Password != "long-password" {
		t.Errorf("after an edit without passwords = username %q password set %v", p.Username, p.Password != "")
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/management-profiles", admin, ""); code != 200 ||
		!strings.Contains(body, `"username":"svc2"`) || strings.Contains(body, "long-password") {
		t.Errorf("list = %d %s", code, body)
	}

	code, body = call(t, ts, http.MethodPost, "/v1/devices", admin, `{"name":"asa1","site":"hq","ip":"10.0.0.1","management":{"profile":"ops","platform":"asa"}}`)
	if code != 201 || !strings.Contains(body, `"profile":"ops"`) || !strings.Contains(body, `"platform":"asa"`) {
		t.Fatalf("a device with an account = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/management-profiles/ops", admin, ""); code != 409 {
		t.Errorf("deleting a profile a device names = %d, want 409", code)
	}

	// The login test: all is well, and the host key met at first contact
	// is the device's from now on.
	var check devmgmt.Check
	api.ManagementTest = func(_ context.Context, target devmgmt.Target, _ devmgmt.Ours) (devmgmt.Check, error) {
		if target.User != "svc2" || target.Password != "long-password" {
			t.Errorf("logged in as %q with %q", target.User, target.Password)
		}
		return check, nil
	}
	met, other := aHostKey(t), aHostKey(t)
	check = devmgmt.Check{Platform: devmgmt.ASA, HostKey: met, Entries: 1,
		Servers: []devmgmt.Server{{Address: "198.51.100.7", Ours: true}, {Address: "10.9.9.9", Ours: false}}}
	code, body = call(t, ts, http.MethodPost, "/v1/devices/asa1/management/test", admin, "")
	if code != 200 || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"platform":"asa"`) ||
		!strings.Contains(body, `"host_key_fingerprint":"ssh-ed25519 SHA256:`) || strings.Contains(body, met) ||
		!strings.Contains(body, `"servers":[{"address":"198.51.100.7","ours":true},{"address":"10.9.9.9","ours":false}]`) {
		t.Errorf("test = %d %s", code, body)
	}
	if d := k.device(t, "asa1"); d.Management.HostKey != met || len(d.Management.Servers) != 2 || !d.Management.Servers[0].Ours {
		t.Errorf("the host key met first is not kept, nor the servers: %q %+v", d.Management.HostKey, d.Management.Servers)
	}

	// The device presents another host key: refused and said — and kept
	// only once the administrator accepts it.
	check = devmgmt.Check{Platform: devmgmt.ASA, HostKey: other, HostKeyChanged: true,
		Servers: []devmgmt.Server{{Address: "10.9.9.7", Ours: true}}}
	if code, body = call(t, ts, http.MethodPost, "/v1/devices/asa1/management/test", admin, ""); code != 200 ||
		!strings.Contains(body, `"ok":false`) || !strings.Contains(body, `"host_key_changed":true`) {
		t.Errorf("a changed host key = %d %s", code, body)
	}
	if d := k.device(t, "asa1"); d.Management.HostKey != met {
		t.Errorf("a changed host key was kept without a word: %q", d.Management.HostKey)
	}
	// (That look read "10.9.9.7" alone; a machine that is not the one
	// accepted does not get to say what the device has.)
	if d := k.device(t, "asa1"); len(d.Management.Servers) != 2 {
		t.Errorf("a changed host key's reading was kept: %+v", d.Management.Servers)
	}
	if code, body = call(t, ts, http.MethodPost, "/v1/devices/asa1/management/test", admin, `{"accept_host_key":true}`); code != 200 ||
		!strings.Contains(body, `"host_key_changed":false`) {
		t.Errorf("accepting it = %d %s", code, body)
	}
	if d := k.device(t, "asa1"); d.Management.HostKey != other {
		t.Errorf("the accepted host key is not kept: %q", d.Management.HostKey)
	}

	// A refused account is a finding, not a failure to find out.
	check = devmgmt.Check{LoginRefused: true}
	if code, body = call(t, ts, http.MethodPost, "/v1/devices/asa1/management/test", admin, ""); code != 200 ||
		!strings.Contains(body, `"login_refused":true`) || !strings.Contains(body, `"ok":false`) {
		t.Errorf("a refused account = %d %s", code, body)
	}
	api.ManagementTest = func(context.Context, devmgmt.Target, devmgmt.Ours) (devmgmt.Check, error) {
		return devmgmt.Check{}, errors.New("devmgmt: could not reach 10.0.0.1: timeout")
	}
	if code, body = call(t, ts, http.MethodPost, "/v1/devices/asa1/management/test", admin, ""); code != 200 ||
		!strings.Contains(body, `"unreachable":"could not reach`) {
		t.Errorf("an unreachable device = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/nope/management/test", admin, ""); code != 404 {
		t.Errorf("a device there is not = %d, want 404", code)
	}

	// The device's servers are the administrator's to speak for: the
	// second is the platform's too; one more is entered, for a device
	// whose configuration cannot be read. Saving without them keeps what
	// is on record.
	code, body = call(t, ts, http.MethodPut, "/v1/devices/asa1", admin,
		`{"name":"asa1","ip":"10.0.0.1","management":{"profile":"ops","platform":"asa","servers":[{"address":"198.51.100.7","ours":true},{"address":"10.9.9.9","ours":true},{"address":"10.9.9.7","ours":true}]}}`)
	want := []model.DeviceServer{
		{Address: "198.51.100.7", Ours: true},
		{Address: "10.9.9.9", Ours: true, Marked: true},
		{Address: "10.9.9.7", Ours: true, Marked: true, Entered: true},
	}
	if code != 200 || !strings.Contains(body, `"servers_known":true`) ||
		!strings.Contains(body, `"servers":[{"address":"198.51.100.7","ours":true},{"address":"10.9.9.9","ours":true,"marked":true},{"address":"10.9.9.7","ours":true,"marked":true,"entered":true}]`) {
		t.Errorf("speaking for the servers = %d %s", code, body)
	}
	if got := k.device(t, "asa1").Management.Servers; !slices.Equal(got, want) {
		t.Errorf("on record = %+v, want %+v", got, want)
	}
	if code, body = call(t, ts, http.MethodPut, "/v1/devices/asa1", admin, `{"name":"asa1","ip":"10.0.0.1","management":{"profile":"ops","platform":"asa"}}`); code != 200 {
		t.Errorf("saving without a word on them = %d %s", code, body)
	}
	if got := k.device(t, "asa1").Management.Servers; !slices.Equal(got, want) {
		t.Errorf("saving without a word on them = %+v, want them kept", got)
	}
	if code, _ := call(t, ts, http.MethodPut, "/v1/devices/asa1", admin,
		`{"name":"asa1","ip":"10.0.0.1","management":{"profile":"ops","servers":[{"address":"hq","ours":true}]}}`); code != 400 {
		t.Errorf("a server that is not an address = %d, want 400", code)
	}

	// A device that has not said what it is yet: its first login test keeps
	// what it is and the servers it has — the one does not undo the other.
	if code, body := call(t, ts, http.MethodPost, "/v1/devices", admin, `{"name":"sw9","site":"hq","ip":"10.0.0.9","management":{"profile":"ops"}}`); code != 201 {
		t.Fatalf("a device = %d %s", code, body)
	}
	api.ManagementTest = func(_ context.Context, _ devmgmt.Target, _ devmgmt.Ours) (devmgmt.Check, error) {
		return check, nil
	}
	check = devmgmt.Check{Platform: devmgmt.IOS, HostKey: met, Entries: 1, Servers: []devmgmt.Server{{Address: "198.51.100.7", Ours: true}}}
	if code, body = call(t, ts, http.MethodPost, "/v1/devices/sw9/management/test", admin, ""); code != 200 || !strings.Contains(body, `"platform":"ios"`) {
		t.Errorf("a first test = %d %s", code, body)
	}
	if d := k.device(t, "sw9"); d.Management.Platform != "ios" || len(d.Management.Servers) != 1 || !d.Management.Servers[0].Ours {
		t.Errorf("after a first test: platform %q, servers %+v", d.Management.Platform, d.Management.Servers)
	}

	// Freed of both devices, the profile can go.
	for _, body := range []string{
		`{"name":"asa1","ip":"10.0.0.1","management":{"profile":""}}`,
		`{"name":"sw9","ip":"10.0.0.9","management":{"profile":""}}`,
	} {
		name := strings.Split(strings.Split(body, `"name":"`)[1], `"`)[0]
		if code, _ := call(t, ts, http.MethodPut, "/v1/devices/"+name, admin, body); code != 200 {
			t.Fatalf("taking the account off %s = %d", name, code)
		}
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/management-profiles/ops", admin, ""); code != 204 {
		t.Errorf("deleting the profile = %d, want 204", code)
	}
}

const onPolicy = `{"enabled":true,"auto_rotate":true,"every_days":90,"overlap_days":14,"expire_previous":false,"retry_hours":24,"batch":5}`

// TestComplianceModule: off, the module does nothing and offers nothing;
// on, a run replaces the keys that are due and writes them into the
// devices it can log in to, closing the change once the device is seen
// with its new key; and an administrator may ask for either by name.
func TestComplianceModule(t *testing.T) {
	ts, k, api := newKeysServer(t)
	admin := login(t, ts, "admin", "password1")
	if code, body := call(t, ts, http.MethodPost, "/v1/management-profiles", admin, `{"name":"ops","username":"svc","password":"long-password"}`); code != 201 {
		t.Fatalf("profile = %d %s", code, body)
	}
	for _, body := range []string{
		`{"name":"due","site":"hq","ip":"10.0.0.1","tacacs_key":"old-due","management":{"profile":"ops"}}`,
		`{"name":"hand","site":"hq","ip":"10.0.0.2","tacacs_key":"old-hand"}`,
		`{"name":"fresh","site":"hq","ip":"10.0.0.3","tacacs_key":"old-fresh","management":{"profile":"ops"}}`,
		`{"name":"bare","site":"hq","ip":"10.0.0.0/24"}`,
	} {
		if code, body := call(t, ts, http.MethodPost, "/v1/devices", admin, body); code != 201 {
			t.Fatalf("device %s = %d %s", body, code, body)
		}
	}
	old := time.Now().Add(-100 * 24 * time.Hour)
	k.TouchTacacsKey(context.Background(), "due", old)
	k.TouchTacacsKey(context.Background(), "hand", old)
	writes := standIn(api, nil, nil)

	// Off: the default, nothing runs, and nothing is offered.
	if code, body := call(t, ts, http.MethodGet, "/v1/compliance/policy", admin, ""); code != 200 || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("the policy at first = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/compliance/run", admin, ""); code != 200 || !strings.Contains(body, `"off":true`) || len(writes()) != 0 {
		t.Fatalf("a run while off = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/due/keys/tacacs/rotate", admin, ""); code != 409 {
		t.Errorf("rotate while off = %d, want 409", code)
	}

	// On — but only with settings that make sense.
	if code, _ := call(t, ts, http.MethodPut, "/v1/compliance/policy", admin, `{"enabled":true,"every_days":10,"overlap_days":10}`); code != 400 {
		t.Errorf("an overlap as long as the period = %d, want 400", code)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/compliance/policy", admin, onPolicy); code != 200 || !strings.Contains(body, `"enabled":true`) {
		t.Fatalf("the policy switched on = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/compliance", admin, ""); code != 200 ||
		!strings.Contains(body, `"device":"due","state":"due"`) || !strings.Contains(body, `"device":"fresh","state":"ok"`) ||
		!strings.Contains(body, `"device":"bare","state":"none"`) || !strings.Contains(body, `"due":2`) {
		t.Errorf("the report = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/devices", admin, ""); code != 200 || !strings.Contains(body, `"state":"due"`) {
		t.Errorf("the device list says nothing of the keys = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/alerts", admin, ""); code != 200 || !strings.Contains(body, `"code":"key.due"`) {
		t.Errorf("the alerts = %d %s", code, body)
	}

	// A run: both due keys replaced, the oldest first; the one the
	// platform can log in for written into its device.
	code, body := call(t, ts, http.MethodPost, "/v1/compliance/run", admin, "")
	if code != 200 || !strings.Contains(body, `"started":["due","hand"]`) || !strings.Contains(body, `"written":["due"]`) {
		t.Fatalf("the run = %d %s", code, body)
	}
	d := k.device(t, "due")
	if d.TacacsKey == "old-due" || d.TacacsKeyInfo.Rotation == nil || d.TacacsKeyInfo.Rotation.Previous != "old-due" {
		t.Errorf("due's key = %+v", d.TacacsKeyInfo)
	}
	if len(writes()) != 1 || writes()[0].key != d.TacacsKey ||
		!slices.Equal(writes()[0].servers, []devmgmt.Server{{Address: "198.51.100.7", Ours: true}}) {
		t.Errorf("written = %+v", writes())
	}
	// The servers read off the device are its record, for the device list.
	if got := d.Management.Servers; !slices.Equal(got, []model.DeviceServer{{Address: "198.51.100.7", Ours: true}}) {
		t.Errorf("due's servers = %+v", got)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/devices", admin, ""); code != 200 ||
		!strings.Contains(body, `"servers":[{"address":"198.51.100.7","ours":true}]`) {
		t.Errorf("the device list does not say what servers the device has = %d %s", code, body)
	}
	if h := k.device(t, "hand"); h.TacacsKeyInfo.Rotation.Previous != "old-hand" || len(writes()) != 1 {
		t.Errorf("hand was written into: %+v", h.TacacsKeyInfo)
	}
	// The next run closes what the device has moved over for.
	if code, body := call(t, ts, http.MethodPost, "/v1/compliance/run", admin, ""); code != 200 || !strings.Contains(body, `"ended":["due"]`) {
		t.Errorf("the next run = %d %s", code, body)
	}
	if d := k.device(t, "due"); d.TacacsKeyInfo.Rotation.Previous != "" {
		t.Errorf("due's old key is still held: %+v", d.TacacsKeyInfo)
	}

	// By name: a key replaced at once, due or not; and written at once.
	if code, body := call(t, ts, http.MethodPost, "/v1/devices/fresh/keys/tacacs/rotate", admin, ""); code != 200 ||
		!strings.Contains(body, `"state":"ok"`) || !strings.Contains(body, `"servers":["198.51.100.7"]`) || len(writes()) != 2 {
		t.Errorf("rotate now = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/nope/keys/tacacs/rotate", admin, ""); code != 404 {
		t.Errorf("a device there is not = %d, want 404", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/bare/keys/tacacs/rotate", admin, ""); code != 409 {
		t.Errorf("a device with no key = %d, want 409", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/hand/keys/tacacs/rotate", admin, ""); code != 409 {
		t.Errorf("a change already under way = %d, want 409", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/due/keys/tacacs/deploy", admin, ""); code != 409 {
		t.Errorf("deploying with no change under way = %d, want 409", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/hand/keys/tacacs/deploy", admin, ""); code != 200 {
		t.Errorf("deploying a device the platform cannot log in to = %d, want its status", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/compliance/rotate", admin, `{"device":"fresh"}`); code == 200 {
		t.Errorf("the module's route for a device's key is gone: got 200")
	}

	// A key an administrator gives a device by hand is written into it at
	// once where the platform can — and not when told not to.
	code, body = call(t, ts, http.MethodPut, "/v1/devices/due", admin, `{"name":"due","ip":"10.0.0.1","tacacs_key":"by-hand","deploy":false}`)
	if code != 200 {
		t.Fatalf("a key by hand = %d %s", code, body)
	}
	var view struct {
		Previous bool `json:"tacacs_key_previous_held"`
	}
	_ = json.Unmarshal([]byte(body), &view)
	if !view.Previous || len(writes()) != 2 {
		t.Fatalf("a key by hand, not to deploy = previous %v, writes %d", view.Previous, len(writes()))
	}
	code, body = call(t, ts, http.MethodPut, "/v1/devices/due", admin, `{"name":"due","ip":"10.0.0.1","tacacs_key":"by-hand-2"}`)
	if code != 200 {
		t.Fatalf("a key by hand = %d %s", code, body)
	}
	// In its own time: given a moment.
	deadline := time.Now().Add(5 * time.Second)
	for len(writes()) < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(writes()) != 3 || writes()[2].key != "by-hand-2" {
		t.Errorf("the key given by hand was not written into the device: %+v", writes())
	}

	// The policy and the accounts are the administrator's alone to change;
	// rotating is configuration work.
	hash := k.admins["admin"].Hash
	k.admins["op"] = AdminAccount{Username: "op", Hash: hash, Role: "operator"}
	k.admins["pa"] = AdminAccount{Username: "pa", Hash: hash, Role: "policy_admin"}
	op, pa := login(t, ts, "op", "password1"), login(t, ts, "pa", "password1")
	if code, _ := call(t, ts, http.MethodPut, "/v1/compliance/policy", op, onPolicy); code != 403 {
		t.Errorf("an operator switching the policy = %d, want 403", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/management-profiles", pa, `{"name":"x","username":"x","password":"long-password"}`); code != 403 {
		t.Errorf("a policy administrator making an account = %d, want 403", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/compliance/run", op, ""); code != 403 {
		t.Errorf("an operator running the module = %d, want 403", code)
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/compliance", op, ""); code != 200 {
		t.Errorf("an operator reading the report = %d, want 200", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices/fresh/keys/tacacs/rotate", pa, ""); code != 200 {
		t.Errorf("a policy administrator rotating a key = %d, want 200", code)
	}
}

// TestServersOfADevice: the addresses of the platform a device's key goes
// into are its own, read off its configuration when the platform logs in —
// not a setting every device shares. Where nothing says which of a device's
// servers are the platform's, nothing is written and the list is kept with
// the device, for an administrator to mark; a device with one server has
// it from the platform.
func TestServersOfADevice(t *testing.T) {
	ts, k, api := newKeysServer(t)
	admin := login(t, ts, "admin", "password1")
	if code, body := call(t, ts, http.MethodPost, "/v1/management-profiles", admin, `{"name":"ops","username":"svc","password":"long-password"}`); code != 201 {
		t.Fatalf("profile = %d %s", code, body)
	}
	for _, body := range []string{
		`{"name":"one","site":"hq","ip":"10.0.0.1","tacacs_key":"old-one","management":{"profile":"ops"}}`,
		`{"name":"two","site":"hq","ip":"10.0.0.2","tacacs_key":"old-two","management":{"profile":"ops"}}`,
	} {
		if code, body := call(t, ts, http.MethodPost, "/v1/devices", admin, body); code != 201 {
			t.Fatalf("device %s = %d %s", body, code, body)
		}
	}
	old := time.Now().Add(-100 * 24 * time.Hour)
	k.TouchTacacsKey(context.Background(), "one", old)
	k.TouchTacacsKey(context.Background(), "two", old)
	// one has a server it was never seen sending to; two has two, and a
	// third device sent to the first of them.
	servers := map[string][]string{"10.0.0.2": {"198.51.100.7", "10.9.9.8"}}
	writes := standIn(api, nil, servers)
	k.activity["10.0.0.3"] = store.KeyActivity{Servers: []string{"198.51.100.7"}}
	if code, body := call(t, ts, http.MethodPut, "/v1/compliance/policy", admin, onPolicy); code != 200 {
		t.Fatalf("the policy = %d %s", code, body)
	}
	// The policy has no platform addresses any more: they are each device's.
	if code, body := call(t, ts, http.MethodPut, "/v1/compliance/policy", admin,
		`{"enabled":true,"auto_rotate":true,"every_days":90,"overlap_days":14,"servers":["198.51.100.7"]}`); code != 200 || strings.Contains(body, `"servers"`) {
		t.Errorf("the policy keeps platform addresses = %d %s", code, body)
	}
	code, body := call(t, ts, http.MethodPost, "/v1/compliance/run", admin, "")
	if code != 200 || !strings.Contains(body, `"written":["one","two"]`) {
		t.Fatalf("the run = %d %s", code, body)
	}
	want := []devmgmt.Server{{Address: "198.51.100.7", Ours: true}, {Address: "10.9.9.8", Ours: false}}
	if !slices.Equal(writes()[1].servers, want) {
		t.Errorf("two's servers = %+v, want both, the second not the platform's", writes()[1].servers)
	}

	// A device whose servers nothing says of: nothing written, said why,
	// and the list kept with it. (The changes above are closed first.)
	if code, body := call(t, ts, http.MethodPost, "/v1/compliance/run", admin, ""); code != 200 ||
		!strings.Contains(body, `"ended":["one","two"]`) {
		t.Fatalf("closing them = %d %s", code, body)
	}
	servers["10.0.0.2"] = []string{"10.9.9.9", "10.9.9.8"}
	writesBefore := len(writes())
	k.activity = map[string]store.KeyActivity{}
	code, body = call(t, ts, http.MethodPost, "/v1/devices/two/keys/tacacs/rotate", admin, "")
	if code != 200 || strings.Contains(body, `"state":"ok"`) {
		t.Fatalf("a change nothing can be written for = %d %s", code, body)
	}
	var out struct {
		Status compliance.Status `json:"status"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	kind, detail := compliance.Why(out.Status.Error)
	if kind != compliance.WhyAddress || detail != "10.9.9.9, 10.9.9.8" || len(writes()) != writesBefore {
		t.Errorf("kept as %q %q, writes %+v, said %s", kind, detail, writes(), body)
	}
	if got := k.device(t, "two").Management.Servers; !slices.Equal(got, []model.DeviceServer{{Address: "10.9.9.9"}, {Address: "10.9.9.8"}}) {
		t.Errorf("two's servers on record = %+v, want both kept, neither the platform's", got)
	}
	// Marked in the device form: written into that one, on request.
	if code, body := call(t, ts, http.MethodPut, "/v1/devices/two", admin,
		`{"name":"two","ip":"10.0.0.2","management":{"profile":"ops","servers":[{"address":"10.9.9.9","ours":true},{"address":"10.9.9.8","ours":false}]}}`); code != 200 {
		t.Fatalf("marking = %d %s", code, body)
	}
	writesBefore = len(writes())
	if code, body := call(t, ts, http.MethodPost, "/v1/devices/two/keys/tacacs/deploy", admin, ""); code != 200 ||
		!strings.Contains(body, `"state":"ok"`) {
		t.Errorf("deploying once marked = %d %s", code, body)
	}
	if len(writes()) != writesBefore+1 || !slices.Equal(writes()[writesBefore].servers, []devmgmt.Server{{Address: "10.9.9.9", Ours: true}, {Address: "10.9.9.8", Ours: false}}) {
		t.Errorf("written = %+v", writes())
	}
}
