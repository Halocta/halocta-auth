package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"halocta/internal/freeradius"
	"halocta/internal/model"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// radiusAgent is an agent with its radius directory and FreeRADIUS's
// configuration directory under dir, and a stand-in for FreeRADIUS's check.
func radiusAgent(t *testing.T, dir string) *agent {
	t.Helper()
	a := &agent{
		log: quietLogger(), now: time.Now,
		radiusDir:     filepath.Join(dir, "radius"),
		radiusConfig:  filepath.Join(dir, "raddb"),
		sidecarListen: "127.0.0.1:8481",
		restart:       make(chan string, 1),
	}
	a.check = func() error { return nil }
	return a
}

// snapshot is a configuration snapshot with the given devices.
func snapshot(t *testing.T, devices ...model.Device) []byte {
	t.Helper()
	raw, err := json.Marshal(snapshotEnvelope{Version: 1, Site: "site", Config: model.Config{Devices: devices}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var lan = model.Device{Name: "lan", IP: "10.1.0.0/16", RadiusSecret: "lan-secret-long"}
var wan = model.Device{Name: "wan", IP: "10.2.0.0/16", RadiusSecret: "wan-secret-long"}

func (a *agent) clientsFile(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(a.radiusDir, freeradius.ClientsFile))
	if err != nil {
		t.Fatalf("read the clients file: %v", err)
	}
	return string(raw)
}

func (a *agent) issue() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.radiusIssue
}

// TestApplyRadius: the clients follow the snapshot; a file FreeRADIUS
// refuses is never served — the one before it goes back, the engine is not
// started again, and the heartbeat says why — and the next change that is
// accepted clears that.
func TestApplyRadius(t *testing.T) {
	a := radiusAgent(t, t.TempDir())

	a.applyRadius(snapshot(t, lan), true)
	if got := a.clientsFile(t); !strings.Contains(got, "secret = 'lan-secret-long'") || strings.Contains(got, "wan") {
		t.Fatalf("the clients file is not the snapshot's:\n%s", got)
	}
	if got := <-a.restart; got != "radius" {
		t.Fatalf("the engine was asked to start again for %q, want radius", got)
	}

	// A snapshot that changes nothing changes nothing.
	a.applyRadius(snapshot(t, lan), true)
	if got := a.clientsFile(t); !strings.Contains(got, "lan-secret-long") {
		t.Fatalf("the clients file changed under a snapshot that did not: %s", got)
	}
	select {
	case got := <-a.restart:
		t.Fatalf("the engine was asked to start again for %q, want nothing: the clients did not change", got)
	default:
	}

	// What FreeRADIUS refuses is not served, and the engine goes on with
	// what it had.
	a.check = func() error {
		return errors.New("its check says no (exit status 1): /etc/freeradius/clients.conf[9]: Error: Failed to resolve hostname")
	}
	a.applyRadius(snapshot(t, lan, wan), true)
	if got := a.clientsFile(t); strings.Contains(got, "wan") || !strings.Contains(got, "lan-secret-long") {
		t.Fatalf("a refused clients file is in place, or the one before it is gone:\n%s", got)
	}
	if got := a.issue(); !strings.Contains(got, "goes on with the ones it had") || !strings.Contains(got, "Failed to resolve hostname") {
		t.Errorf("the heartbeat does not say why: %q", got)
	}
	select {
	case got := <-a.restart:
		t.Fatalf("the engine was asked to start again for %q with a clients file FreeRADIUS refuses", got)
	default:
	}

	// The next change that FreeRADIUS takes is served, and the complaint is gone.
	a.check = func() error { return nil }
	a.applyRadius(snapshot(t, lan, wan), true)
	if got := a.clientsFile(t); !strings.Contains(got, "wan-secret-long") {
		t.Fatalf("an accepted change was not written:\n%s", got)
	}
	if got := a.issue(); got != "" {
		t.Errorf("the complaint stays after an accepted change: %q", got)
	}
	if got := <-a.restart; got != "radius" {
		t.Fatalf("the engine was asked to start again for %q, want radius", got)
	}
}

func TestApplyRadiusRequiresValidConfigWhenEnablingCRLs(t *testing.T) {
	a := radiusAgent(t, t.TempDir())
	raw := snapshot(t, lan)
	if err := a.applyRadius(raw, false); err != nil {
		t.Fatal(err)
	}
	a.radiusCRLDir = "/var/lib/halocta/crls"
	unreadable := errors.New("unreadable CRL directory")
	a.check = func() error { return unreadable }
	if err := a.applyRadius(raw, false); !errors.Is(err, unreadable) {
		t.Fatalf("startup did not receive configuration failure: %v", err)
	}
	a.check = func() error { return nil }
	if err := a.applyRadius(raw, false); err != nil {
		t.Fatal(err)
	}
	module, err := os.ReadFile(filepath.Join(a.radiusDir, "mods-enabled", "eap"))
	if err != nil || !strings.Contains(string(module), "check_crl = yes") {
		t.Fatalf("missing strict EAP configuration after retry: %v", err)
	}
}

// TestApplyRadiusFirstStart: with no snapshot — a first deployment — the
// clients file is written with no client in it, for FreeRADIUS to start
// with; and nothing is asked of an engine that is not running.
func TestApplyRadiusFirstStart(t *testing.T) {
	a := radiusAgent(t, t.TempDir())
	a.applyRadius(nil, false)
	if got := a.clientsFile(t); strings.Contains(got, "client ") {
		t.Fatalf("clients written from no snapshot:\n%s", got)
	}
	select {
	case got := <-a.restart:
		t.Fatalf("the engine was asked to start again (%q) at a start", got)
	default:
	}
}

// TestRadiusWired: FreeRADIUS's configuration has to lead to the agent's
// files — read off the links, so that it holds before the files exist, as
// on a first start — and nothing of the stock sites may be left beside
// them. The sites may be linked under any name; the modules under their
// own.
func TestRadiusWired(t *testing.T) {
	a := radiusAgent(t, t.TempDir())
	raddb := a.radiusConfig
	for _, d := range []string{"mods-enabled", "sites-enabled"} {
		if err := os.MkdirAll(filepath.Join(raddb, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(from, to string) {
		t.Helper()
		if err := os.Symlink(to, filepath.Join(raddb, from)); err != nil {
			t.Fatal(err)
		}
	}

	// Nothing leads to the agent's files: the engine would run its stock
	// configuration, and the agent says so rather than let it.
	err := a.radiusWired()
	if err == nil || !strings.Contains(err.Error(), "clients.conf") || !strings.Contains(err.Error(), "mods-enabled/rest") {
		t.Fatalf("with nothing linked: %v, want an error naming clients.conf and the modules", err)
	}

	link(freeradius.ClientsFile, filepath.Join(a.radiusDir, freeradius.ClientsFile))
	for _, f := range a.radiusFiles() {
		if strings.HasPrefix(f.Name, "mods-enabled/") {
			link(f.Name, filepath.Join(a.radiusDir, f.Name))
		}
	}
	// The sites under names of the image's choosing, to files not written yet.
	link("sites-enabled/halocta", filepath.Join(a.radiusDir, "sites-enabled", "default"))
	link("sites-enabled/halocta-inner-tunnel", filepath.Join(a.radiusDir, "sites-enabled", "inner-tunnel"))
	if err := a.radiusWired(); err != nil {
		t.Fatalf("wired as the image wires it: %v", err)
	}

	// A stock site left enabled would be served beside the node's own.
	stock := filepath.Join(raddb, "sites-enabled", "default")
	if err := os.Symlink("../sites-available/default", stock); err != nil {
		t.Fatal(err)
	}
	err = a.radiusWired()
	if err == nil || !strings.Contains(err.Error(), "default would be served beside the node's own") {
		t.Fatalf("with a stock site enabled: %v, want an error naming it", err)
	}
	os.Remove(stock)

	// A module linked elsewhere than to the agent's file.
	os.Remove(filepath.Join(raddb, "mods-enabled", "rest"))
	link("mods-enabled/rest", filepath.Join(raddb, "mods-available", "rest"))
	err = a.radiusWired()
	if err == nil || !strings.Contains(err.Error(), "mods-enabled/rest") {
		t.Fatalf("with a module not the agent's: %v, want an error naming it", err)
	}
}

// TestSuperviseRestartsEngine: a service asked to start its engine again —
// what the engine reads at start has changed — does so at once, and only
// the engine: the program before it is not touched.
func TestSuperviseRestartsEngine(t *testing.T) {
	dir := t.TempDir()
	// Two programs of their own: each notes its process id, then stays.
	pids := map[string]string{"decider": filepath.Join(dir, "decider.pids"), "engine": filepath.Join(dir, "engine.pids")}
	for tag, file := range pids {
		path := filepath.Join(dir, tag)
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho $$ >> "+file+"; exec sleep 60\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	saved := protocolServices
	protocolServices = map[string]protocolService{
		"pair": {name: "pair", engine: "engine", procs: []serviceProc{
			{name: "decider", args: func(*agent) []string { return nil }, ready: func(*agent) bool { return true }},
			{name: "engine", args: func(*agent) []string { return nil }},
		}},
	}
	t.Cleanup(func() { protocolServices = saved })

	a := &agent{listen: "127.0.0.1:8482", spoolDir: dir, binDir: dir, log: quietLogger(), now: time.Now,
		restart: make(chan string, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.supervise(ctx, []string{"pair"}) }()

	first := servicePID(t, pids["engine"], 1)
	if second := servicePID(t, pids["engine"], 1); second != first {
		t.Fatalf("the engine changed before it was asked to: %d, then %d", first, second)
	}
	began := time.Now()
	a.restart <- "pair"
	third := servicePID(t, pids["engine"], 2)
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("the engine was started again after %v; it is to be at once, not after a backoff", took)
	}
	if third == first {
		t.Fatalf("the engine was not started again: pid %d", third)
	}
	if err := syscall.Kill(first, 0); err == nil {
		t.Errorf("the engine's old process (pid %d) is still there", first)
	}
	if err := syscall.Kill(servicePID(t, pids["decider"], 1), 0); err != nil {
		t.Errorf("the program before the engine was ended, and was not to be: %v", err)
	}
	// Asking for a service that is not this one does nothing.
	a.restart <- "other"
	time.Sleep(300 * time.Millisecond)
	if n := servicePID(t, pids["engine"], 2); n != third {
		t.Errorf("another service's request restarted the engine: %d, then %d", third, n)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervise = %v", err)
		}
	case <-time.After(serviceStopPatience + 10*time.Second):
		t.Fatal("supervise did not return after it was stopped")
	}
}

// TestEngineAnswers: a service's engine that just started, or just left,
// is given a moment before the service counts as answering or not — an
// engine started again for a change to its configuration is back in tens
// of milliseconds. A service the agent does not run is not its to say.
func TestEngineAnswers(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := &agent{now: func() time.Time { return now }}
	if !a.engineAnswers("radius") {
		t.Fatal("a service the agent does not run is said not to answer")
	}
	a.setEngine("radius", false)
	if !a.engineAnswers("radius") {
		t.Fatal("an engine that has just left counts as an outage at once")
	}
	now = now.Add(engineGrace)
	if a.engineAnswers("radius") {
		t.Fatal("an engine that left and stays away is said to answer")
	}
	a.setEngine("radius", true)
	if !a.engineAnswers("radius") {
		t.Fatal("an engine that is running is said not to answer")
	}
}

// TestSelfSigned: the stand-in certificate is a key with the certificate
// for it, for the name given.
func TestSelfSigned(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := standInCertificate("node-1", key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certBlock, rest := pem.Decode([]byte(certPEM))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(rest) > 0 {
		t.Fatalf("the certificate is not one PEM certificate: %v", certBlock)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("stand-in certificate does not use the node key")
	}
	if cert.Subject.CommonName != "node-1" || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "node-1" {
		t.Errorf("the certificate is for %q %v, want node-1", cert.Subject.CommonName, cert.DNSNames)
	}
	// Signed with its own key: CheckSignatureFrom would have it be a CA.
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Errorf("the certificate is not signed with its own key: %v", err)
	}
	if time.Until(cert.NotAfter) < 29*24*time.Hour {
		t.Errorf("the stand-in is good for %v, want about a month", time.Until(cert.NotAfter))
	}
}

// TestRadiusComplaint: what FreeRADIUS said of a configuration it refused
// is its errors, briefly; with none, the last of what it said.
func TestRadiusComplaint(t *testing.T) {
	out := []byte("Info: Starting\nInfo: reading configuration\nError: /etc/freeradius/clients.conf[9]: Failed to resolve hostname\nError: Errors reading or parsing radiusd.conf\n")
	if got := radiusComplaint(out); !strings.Contains(got, "Failed to resolve hostname") || strings.Contains(got, "Info:") {
		t.Errorf("complaint = %q, want the errors only", got)
	}
	if got := radiusComplaint([]byte("something else\nlast words")); !strings.HasSuffix(got, "last words") {
		t.Errorf("complaint without errors = %q, want the last of it", got)
	}
	if got := radiusComplaint(nil); got != "" {
		t.Errorf("complaint about nothing = %q, want empty", got)
	}
}
