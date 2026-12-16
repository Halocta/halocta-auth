package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"halocta/internal/freeradius"
	"halocta/internal/model"
)

// FreeRADIUS as the node's RADIUS service, beside the auth-sidecar that
// decides (docs/design-distributed.md, section 14, second phase).
//
// The agent keeps what the engine reads, under its radius directory:
//
//	clients.conf                      the devices and their shared secrets
//	mods-enabled/rest, restmschap     the bridges to the auth-sidecar
//	mods-enabled/eap                  802.1X
//	sites-enabled/default, inner-tunnel
//	certs/server.key and certs/active/{server.pem,ca.pem}
//
// and the engine's own configuration directory points at them: the site
// image links them in, and radiusWired checks that it does — else the engine
// would come up serving its stock configuration, clients of its own and
// all, and look like a RADIUS service while being nothing of the kind.
//
// What does not depend on the configuration is written when the agent
// starts. What does is the clients. FreeRADIUS reads the clients when it
// starts and at no other time — SIGHUP makes it read its modules and virtual
// servers again, not its clients (measured on 3.2.7) — so a change to them
// is a new start for the engine. The agent has FreeRADIUS check the new
// file first: one it refuses would keep the engine from starting, so then
// the file it had is put back and the engine goes on with it, and the
// management node is told. The start itself takes tens of milliseconds
// (measured: 8 ms to leave, under 50 to be ready), inside a device's
// retransmission.

const (
	// radiusCheckTimeout bounds FreeRADIUS's check of its configuration;
	// it takes tens of milliseconds.
	radiusCheckTimeout = 15 * time.Second
	// The modes of the agent's radius directory: its own, and the group
	// FreeRADIUS reads as; no one else — every shared secret and the
	// server key are in there.
	radiusDirMode  os.FileMode = 0o750
	radiusFileMode os.FileMode = 0o640
)

// runsRadius says whether this node runs the RADIUS service.
func (a *agent) runsRadius() bool {
	for _, svc := range a.nodeServices() {
		if svc == "radius" {
			return true
		}
	}
	return false
}

// prepareRadius makes what FreeRADIUS reads before the agent starts it (or,
// where the agent does not run the services, before an administrator does):
// the files that do not depend on the configuration, a server certificate
// for EAP if the node has none, and the clients from the snapshot on disk.
func (a *agent) prepareRadius() error {
	if err := a.radiusGroup(); err != nil {
		return err
	}
	if err := a.radiusWired(); err != nil {
		return err
	}
	changed, err := a.writeRadiusStatic()
	if err != nil {
		return err
	}
	if err := a.ensureRadiusCert(); err != nil {
		return err
	}
	clients, _ := freeradius.Clients(model.Config{})
	dictionary, _ := freeradius.Dictionary(nil)
	for name, body := range map[string]string{
		freeradius.ClientsFile: clients, freeradius.DictionaryFile: dictionary,
	} {
		path := filepath.Join(a.radiusDir, name)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if err := a.writeRadiusFile(path, []byte(body), radiusFileMode); err != nil {
				return err
			}
		}
	}
	// From the snapshot on disk; on a first deployment there is none yet,
	// and then the file is written with no client in it, for FreeRADIUS to
	// start with — it is written again when the first snapshot arrives.
	raw, err := os.ReadFile(filepath.Join(a.stateDir, snapshotFile))
	if a.radiusCRLDir != "" && err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := a.applyRadius(raw, false); err != nil && a.radiusCRLDir != "" {
		return err
	}
	if changed && !a.supervising {
		a.log.Warn("what FreeRADIUS reads when it starts has changed: start it again for the change to be served", "dir", a.radiusDir)
	}
	return nil
}

// radiusGroup finds who FreeRADIUS reads its files as once it has dropped
// its privileges: the user it runs as, and that user's group. FreeRADIUS
// reads its configuration as root, then drops to that user, and only then
// loads its modules — the server key among them. So the files are the
// agent's, and that group may read them.
func (a *agent) radiusGroup() error {
	group, err := user.LookupGroup(a.radiusUser)
	if err != nil {
		// A user whose group is named otherwise than it is: its own.
		u, uerr := user.Lookup(a.radiusUser)
		if uerr != nil {
			return fmt.Errorf("FreeRADIUS's user: -radius-user %s is no user of this machine", a.radiusUser)
		}
		group = &user.Group{Gid: u.Gid}
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return fmt.Errorf("FreeRADIUS's user %s: its group: %w", a.radiusUser, err)
	}
	a.radiusGid = gid
	return nil
}

// radiusFiles are the agent's files for FreeRADIUS.
func (a *agent) radiusFiles() []freeradius.File {
	return freeradius.Static("http://"+a.sidecarListen, filepath.Join(a.radiusDir, "certs", "active"), false, false, a.radiusCRLDir)
}

// radiusWired says whether FreeRADIUS's configuration leads to the agent's
// files: each of them is reached from the engine's configuration directory,
// and no site that is not one of them is enabled beside them.
func (a *agent) radiusWired() error {
	root := a.radiusDir + string(os.PathSeparator)
	var missing, stray []string
	if !linksTo(filepath.Join(a.radiusConfig, freeradius.ClientsFile), filepath.Join(a.radiusDir, freeradius.ClientsFile)) {
		missing = append(missing, freeradius.ClientsFile)
	}
	// The modules are reached by their own names: a module is called what
	// its file is. The sites by any: a virtual server is called what it
	// says inside.
	sites := map[string]bool{}
	for _, f := range a.radiusFiles() {
		if strings.HasPrefix(f.Name, "sites-enabled"+string(os.PathSeparator)) {
			sites[filepath.Join(a.radiusDir, f.Name)] = false
		} else if !linksTo(filepath.Join(a.radiusConfig, f.Name), filepath.Join(a.radiusDir, f.Name)) {
			missing = append(missing, f.Name)
		}
	}
	entries, _ := filepath.Glob(filepath.Join(a.radiusConfig, "sites-enabled", "*"))
	for _, e := range entries {
		target, ok := linkTarget(e)
		if _, ours := sites[target]; ok && ours {
			sites[target] = true
		} else {
			stray = append(stray, filepath.Base(e))
		}
	}
	var names []string
	for path, reached := range sites {
		if !reached {
			names = append(names, strings.TrimPrefix(path, root))
		}
	}
	sort.Strings(names)
	missing = append(missing, names...)
	if len(missing) == 0 && len(stray) == 0 {
		return nil
	}
	var why []string
	if len(missing) > 0 {
		why = append(why, "nothing in it leads to "+strings.Join(missing, ", "))
	}
	if len(stray) > 0 {
		why = append(why, "and "+strings.Join(stray, ", ")+" would be served beside the node's own")
	}
	return fmt.Errorf("FreeRADIUS's configuration in %s is not this node's: %s (see deploy/distributed/site-node/README.md)",
		a.radiusConfig, strings.Join(why, ""))
}

// linkTarget is where a link leads, as an absolute path; ok is false for
// anything that is not a link.
func linkTarget(path string) (string, bool) {
	target, err := os.Readlink(path)
	if err != nil {
		return "", false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return filepath.Clean(target), true
}

// linksTo says whether path is a link to the file to. It is read off the
// link itself, so that it holds before the target exists — as on a first
// start, when the agent has yet to write the files.
func linksTo(path, to string) bool {
	target, ok := linkTarget(path)
	return ok && target == to
}

// writeRadiusStatic writes the files that do not depend on the
// configuration where their content changed — as it does when the agent was
// upgraded. It says whether any did.
func (a *agent) writeRadiusStatic() (bool, error) {
	changed := false
	for _, f := range a.radiusFiles() {
		path := filepath.Join(a.radiusDir, f.Name)
		if old, err := os.ReadFile(path); err == nil && (string(old) == f.Body || f.Name == "mods-enabled/eap") {
			continue
		}
		if err := a.writeRadiusFile(path, []byte(f.Body), radiusFileMode); err != nil {
			return changed, fmt.Errorf("write %s: %w", f.Name, err)
		}
		changed = true
	}
	return changed, nil
}

// nodeID is the name the management node gave this node; "" before it enrolled.
func (a *agent) nodeID() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state.NodeID
}

// applyRadius brings FreeRADIUS's clients in line with a configuration
// snapshot — the devices that have a RADIUS shared secret — or, with no
// snapshot, with none. Where the file's content changes, FreeRADIUS is asked to check what it would now read,
// and — when the engine runs under this agent (restart) — is started again.
func (a *agent) applyRadius(raw []byte, restart bool) error {
	a.radiusMu.Lock()
	defer a.radiusMu.Unlock()
	var env snapshotEnvelope
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &env); err != nil {
			a.log.Error("configuration snapshot does not read", "err", err)
			return err
		}
	}
	clients, problems := freeradius.Clients(env.Config)
	for _, p := range problems {
		a.log.Warn("left out of FreeRADIUS", "device problem", p)
	}
	dictionary, err := freeradius.Dictionary(env.Config.RadiusDictionary)
	if err != nil {
		a.setRadiusIssue("invalid RADIUS dictionary: " + err.Error())
		return err
	}
	if len(env.Config.RadiusDictionary) > 0 {
		cfg, _ := os.ReadFile(filepath.Join(a.radiusConfig, "dictionary"))
		include := "$INCLUDE " + filepath.Join(a.radiusDir, freeradius.DictionaryFile)
		wired := false
		for _, line := range strings.Split(string(cfg), "\n") {
			if strings.Join(strings.Fields(line), " ") == include {
				wired = true
				break
			}
		}
		if !wired {
			err := fmt.Errorf("FreeRADIUS dictionary needs %s", include)
			a.setRadiusIssue(err.Error())
			return err
		}
	}
	type previousFile struct {
		path string
		body []byte
	}
	var previous []previousFile
	rollback := func() {
		for _, file := range previous {
			if file.body == nil {
				_ = os.Remove(file.path)
			} else if err := a.writeRadiusFile(file.path, file.body, radiusFileMode); err != nil {
				a.log.Error("could not restore FreeRADIUS file", "path", file.path, "err", err)
			}
		}
	}
	var machine *model.RadiusMachineTrust
	if env.Config.Site != nil {
		machine = env.Config.Site.RadiusMachine
	}
	eap, site := freeradius.MachineFiles(filepath.Join(a.radiusDir, "certs", "active"), false, env.Config.Site != nil && env.Config.Site.RadiusTTLSPAP, machine, a.radiusCRLDir)
	files := []struct{ name, body string }{
		{freeradius.ClientsFile, clients}, {freeradius.DictionaryFile, dictionary},
		{"mods-enabled/eap", eap}, {"sites-enabled/default", site},
	}
	if machine != nil {
		files = append(files, struct{ name, body string }{"certs/machine-ca.pem", machine.CAPEM})
	}
	for _, file := range files {
		path := filepath.Join(a.radiusDir, file.name)
		old, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			rollback()
			a.setRadiusIssue(err.Error())
			return err
		}
		if string(old) == file.body {
			continue
		}
		previous = append(previous, previousFile{path: path, body: old})
		if err := a.writeRadiusFile(path, []byte(file.body), radiusFileMode); err != nil {
			rollback()
			a.setRadiusIssue(err.Error())
			return err
		}
	}
	if len(previous) == 0 {
		a.setRadiusIssue("")
		return nil
	}
	if err := a.checkRadius(); err != nil {
		rollback()
		a.setRadiusIssue("FreeRADIUS refused the new RADIUS configuration, and goes on with the ones it had: " + err.Error())
		a.log.Error("FreeRADIUS refused the new RADIUS configuration", "err", err)
		return err
	}
	a.setRadiusIssue("")
	a.log.Info("FreeRADIUS configuration changed", "clients", freeradius.RadiusClients(env.Config), "left_out", len(problems))
	if restart {
		a.restartRadius()
	}
	return nil
}

func (a *agent) restartRadius() {
	// One request is enough for any number of changes in a row.
	select {
	case a.restart <- "radius":
	default:
	}
}

// checkRadius has FreeRADIUS read its whole configuration and say whether
// it would start with it. A clients file it refuses is found now, while the
// engine that runs still serves with the file it had — not by the engine
// failing to start.
func (a *agent) checkRadius() error {
	if a.check != nil {
		return a.check() // a test stands in for FreeRADIUS
	}
	ctx, cancel := context.WithTimeout(context.Background(), radiusCheckTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, a.radiusBinary, "-C", "-d", a.radiusConfig, "-l", "stdout").CombinedOutput()
	if err == nil {
		return nil
	}
	return fmt.Errorf("its check says no (%v): %s", err, radiusComplaint(out))
}

// radiusComplaint is what FreeRADIUS said of a configuration it refused:
// its errors, the last few.
func radiusComplaint(out []byte) string {
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); strings.Contains(l, "Error") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		lines = strings.Fields(strings.TrimSpace(string(out)))
		return strings.Join(lines[len(lines)-min(12, len(lines)):], " ")
	}
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return strings.Join(lines, " | ")
}

// setRadiusIssue notes, for the heartbeat, why FreeRADIUS is not serving
// the clients as the management node has them; "" clears it.
func (a *agent) setRadiusIssue(msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.radiusIssue = msg
}

// writeRadiusFile writes one of the agent's files for FreeRADIUS so that
// it is either the old content or the new one after a crash — a temporary
// file, fsync, rename — readable by the group FreeRADIUS drops to and by no
// one else.
func (a *agent) writeRadiusFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, radiusDirMode); err != nil {
		return err
	}
	if err := a.own(dir, true); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = a.own(tmp, false)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// own gives a file or directory of the radius directory to root and to the
// group FreeRADIUS reads as, with the agent's modes for it. An agent that is
// not root leaves the ownership as it is: the files are its own user's, and
// FreeRADIUS runs as that user or it does not read them — which its check
// says.
func (a *agent) own(path string, dir bool) error {
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 0, a.radiusGid); err != nil {
			return err
		}
	}
	if dir {
		return os.Chmod(path, radiusDirMode)
	}
	return nil
}

// syncDir makes a rename in dir survive a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
