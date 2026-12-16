package store

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"halocta/internal/model"
)

// TestPGDeviceServers: the TACACS+ servers a device has are kept with the
// device, each with whether it is the platform's — and writing them
// touches nothing else of the device: not its key, not the change of key
// under way on it, not how the platform logs in to it. What the devices
// send to the platform is in the log, for telling their servers apart.
func TestPGDeviceServers(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run the PostgreSQL integration test", dsn)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)

	d := model.Device{Name: "sw1", IP: "10.0.0.1", TacacsKey: "k-one", TacacsKeyInfo: &model.KeyInfo{SetAt: time.Now()},
		Management: &model.DeviceManagement{Profile: "ops", Platform: "ios"}}
	if err := pg.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	_, before, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Read off the device: a primary and a backup, the backup not known to
	// be the platform's.
	servers := []model.DeviceServer{{Address: "198.51.100.7", Ours: true}, {Address: "10.9.9.8"}}
	if err := pg.SetDeviceServers(ctx, "sw1", servers); err != nil {
		t.Fatal(err)
	}
	_, after, err := pg.LoadConfig(ctx)
	if err != nil || after == before {
		t.Fatalf("recording them did not make a new configuration: %d → %d, err = %v", before, after, err)
	}
	got, err := deviceOf(ctx, pg, "sw1")
	if err != nil || !slices.Equal(got.Management.Servers, servers) {
		t.Errorf("servers = %+v, want %+v (err = %v)", got.Management.Servers, servers, err)
	}
	// And nothing else of the device moved.
	if got.TacacsKey != "k-one" || got.Management.Profile != "ops" || got.Management.Platform != "ios" {
		t.Errorf("the device = %+v", got)
	}

	// A change of key under way, and its being written, go on around it:
	// the servers stay.
	if err := pg.RotateTacacsKey(ctx, "sw1", "k-two", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetDeviceServers(ctx, "sw1", []model.DeviceServer{{Address: "198.51.100.7", Ours: true}}); err != nil {
		t.Fatal(err)
	}
	if err := pg.TacacsKeyDeployed(ctx, "sw1", time.Now(), "ios", "ssh-rsa AAAA"); err != nil {
		t.Fatal(err)
	}
	if got, err = deviceOf(ctx, pg, "sw1"); err != nil || got.TacacsKey != "k-two" || got.TacacsKeyInfo.Rotation == nil ||
		got.TacacsKeyInfo.Rotation.Previous != "k-one" || got.TacacsKeyInfo.Rotation.SavedAt.IsZero() ||
		!slices.Equal(got.Management.Servers, []model.DeviceServer{{Address: "198.51.100.7", Ours: true}}) ||
		got.Management.HostKey != "ssh-rsa AAAA" {
		t.Errorf("around a change of key = key %q, %+v, servers %+v (err = %v)", got.TacacsKey, got.TacacsKeyInfo, got.Management.Servers, err)
	}

	// An administrator's word is kept as it was said.
	marked := []model.DeviceServer{{Address: "198.51.100.7", Ours: false, Marked: true}, {Address: "10.9.9.7", Ours: true, Marked: true, Entered: true}}
	if err := pg.SetDeviceServers(ctx, "sw1", marked); err != nil {
		t.Fatal(err)
	}
	if got, err = deviceOf(ctx, pg, "sw1"); err != nil || !slices.Equal(got.Management.Servers, marked) {
		t.Errorf("marked = %+v, want %+v (err = %v)", got.Management.Servers, marked, err)
	}
	// Nothing found is a reading too — known to be none.
	if err := pg.SetDeviceServers(ctx, "sw1", nil); err != nil {
		t.Fatal(err)
	}
	if got, err = deviceOf(ctx, pg, "sw1"); err != nil || got.Management.Servers == nil || len(got.Management.Servers) != 0 {
		t.Errorf("none found = %+v, want none, and known (err = %v)", got.Management.Servers, err)
	}
	if err := pg.SetDeviceServers(ctx, "nope", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("a device there is not = %v, want not found", err)
	}

	// What the devices send to the platform: this device to two of its
	// addresses, another to one of them.
	now := time.Now()
	var events []model.AuthEvent
	for _, e := range []struct{ nas, server string }{
		{"10.0.0.1", "198.51.100.7"}, {"10.0.0.1", "10.9.9.7"}, {"10.0.0.2", "10.9.9.7"},
	} {
		events = append(events, model.AuthEvent{Time: now, Node: "n1", Protocol: "tacacs", Username: "alice",
			NASIP: e.nas, Server: e.server, Method: "ascii", Result: "success"})
	}
	if err := pg.WriteAuthLog(ctx, events); err != nil {
		t.Fatal(err)
	}
	activity, err := pg.KeyActivity(ctx, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// (In whatever order the database groups them.)
	if a := activity["10.0.0.1"]; !sameAddresses(a.Servers, "10.9.9.7", "198.51.100.7") {
		t.Errorf("what sw1 sent to = %v", a.Servers)
	}
	if a := activity["10.0.0.2"]; !sameAddresses(a.Servers, "10.9.9.7") {
		t.Errorf("what the other sent to = %v", a.Servers)
	}
}

// sameAddresses says whether got is exactly the addresses given, in any
// order.
func sameAddresses(got []string, want ...string) bool {
	a, b := slices.Clone(got), slices.Clone(want)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func deviceOf(ctx context.Context, pg *PG, name string) (model.Device, error) {
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil {
		return model.Device{}, err
	}
	for _, d := range cfg.Devices {
		if d.Name == name {
			return d, nil
		}
	}
	return model.Device{}, ErrNotFound
}

func TestPGDeviceSite(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)
	d := model.Device{Name: "switch", IP: "192.0.2.1"}
	if err := pg.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := deviceOf(ctx, pg, d.Name)
	if err != nil || got.Site != "" {
		t.Fatal("legacy inventory", err)
	}
	d.Site = "east"
	if err := pg.UpsertDevice(ctx, d); !errors.Is(err, ErrDeviceSite) {
		t.Fatalf("unknown site: %v", err)
	}
	if err := pg.UpsertSite(ctx, Site{Name: d.Site}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err = deviceOf(ctx, pg, d.Name)
	if err != nil || got.Site != d.Site {
		t.Fatal("assignment", err)
	}
	if err := pg.DeleteSite(ctx, d.Site); !errors.Is(err, ErrSiteHasDevices) {
		t.Fatalf("site delete: %v", err)
	}
}

func TestPGConcurrentDeviceCreate(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run the PostgreSQL integration test", pgTestDSN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)

	before, err := pg.ConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	devices := []model.Device{
		{Name: "edge", IP: "192.0.2.10", RadiusSecret: "first-radius", TacacsKey: "first-tacacs"},
		{Name: "edge", IP: "192.0.2.11", RadiusSecret: "second-radius", TacacsKey: "second-tacacs"},
	}
	type result struct {
		device model.Device
		err    error
	}
	start := make(chan struct{})
	results := make(chan result, len(devices))
	for _, d := range devices {
		go func() {
			<-start
			results <- result{d, pg.CreateDevice(ctx, d)}
		}()
	}
	close(start)
	var winner model.Device
	conflicts := 0
	for range devices {
		r := <-results
		switch {
		case r.err == nil:
			winner = r.device
		case errors.Is(r.err, ErrDeviceExists):
			conflicts++
		default:
			t.Fatal(r.err)
		}
	}
	cfg, after, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if conflicts != 1 || after != before+1 || len(cfg.Devices) != 1 {
		t.Fatalf("conflicts=%d, version delta=%d, devices=%d", conflicts, after-before, len(cfg.Devices))
	}
	got := cfg.Devices[0]
	if got.IP != winner.IP || got.RadiusSecret != winner.RadiusSecret || got.TacacsKey != winner.TacacsKey {
		t.Error("duplicate create changed the first device")
	}
}
