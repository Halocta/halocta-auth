package devmgmt

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strings"

	"halocta/internal/model"
)

// Platform is a device's operating system: it says how its key is set.
type Platform string

// The platforms a key can be changed on.
const (
	IOS    Platform = "ios"    // Cisco IOS and IOS-XE
	NXOS   Platform = "nxos"   // Cisco NX-OS
	ASA    Platform = "asa"    // Cisco ASA
	Huawei Platform = "huawei" // Huawei VRP
)

// Platforms lists them, as a form offers them.
var Platforms = []Platform{IOS, NXOS, ASA, Huawei}

// Detect tells the platform from what its version command says; "" when
// it is none of these.
func Detect(version string) Platform {
	switch {
	case strings.Contains(version, "Adaptive Security Appliance"):
		return ASA
	case strings.Contains(version, "Nexus Operating System"):
		return NXOS
	case strings.Contains(version, "Cisco IOS"):
		return IOS
	case strings.Contains(version, "Huawei") || strings.Contains(version, "Versatile Routing Platform"):
		return Huawei
	}
	return ""
}

// Report is what a change of key on a device did.
type Report struct {
	Platform Platform
	// HostKey is the device's SSH host key as accepted, to be recorded.
	HostKey string
	// Servers are the TACACS+ servers the device is configured with, each
	// with whether it is the platform's own; Entries is how many of them
	// the key was put into.
	Servers []Server
	Entries int
	// Commands is what changes the key, as run, with the key masked.
	Commands []string
	// Committed: the change had to be committed to take effect — as on
	// Huawei's current VRP — and was. Saved: the device's startup
	// configuration was written. Probed: the device was made to send a
	// login, so that the platform can see which key it used.
	Committed, Saved, Probed bool
	// ProbeSaid is why the device could not be made to send a login; Said,
	// what it answered when it refused something.
	ProbeSaid, Said string
}

var (
	// ErrNotCommitted: the device keeps its changes in a candidate
	// configuration until they are committed, and that did not happen —
	// the key is not in effect.
	ErrNotCommitted = errors.New("devmgmt: the key is set, but was not committed")
	// ErrNotSaved: the key is in effect but could not be saved — it would
	// be the old one again after a restart.
	ErrNotSaved = errors.New("devmgmt: the key is set, but was not saved")
)

// Server is a TACACS+ server the device is configured with.
type Server struct {
	Address string `json:"address"`
	// Ours: it is the platform's own — an address the platform is reached
	// at — so the key it holds is this device's key.
	Ours bool `json:"ours"`
}

// Ours says, for an address the device is configured with, whether it is
// the platform's own. It is given every address the device has, for the
// answer may depend on how many there are: a device with one server has
// it from the platform. What the device sends to the platform says which
// address that is; the others are known by other devices sending to them,
// or by an administrator marking them on the device.
type Ours func(found []string, address string) bool

// ChangeKey puts key into the device's configuration — into every entry
// for a server of the platform's, the primary and any backup — and saves
// it. The platform must already be accepting key beside the old one when
// this is called: a change that goes wrong halfway leaves the device with
// either, and both work. With no Ours, every TACACS+ server the device
// has is taken to be the platform's.
//
// When platform is empty it is found out from the device.
func ChangeKey(ctx context.Context, t Target, platform Platform, ours Ours, key string) (Report, error) {
	s, err := Connect(ctx, t)
	if err != nil {
		return Report{}, err
	}
	defer s.Close()
	return changeKey(s, t, platform, ours, key)
}

// changeKey is ChangeKey on a session that is logged in.
func changeKey(s *Session, t Target, platform Platform, ours Ours, key string) (Report, error) {
	var rep Report
	var err error
	if platform == "" {
		if platform, err = whatIs(s); err != nil {
			return rep, err
		}
	}
	d, ok := drivers[platform]
	if !ok {
		return rep, fmt.Errorf("devmgmt: not a platform a key can be changed on: %q", platform)
	}
	rep.Platform, rep.HostKey = platform, s.HostKey()
	r, err := prepare(s, d, t)
	if err != nil {
		if errors.Is(err, ErrRejected) {
			rep.Said = err.Error()
		}
		return rep, err
	}
	plan, err := d.plan(r.config, platformServers(d, r.config, ours, &rep), key)
	if err != nil {
		return rep, err
	}
	for _, c := range plan {
		rep.Commands = append(rep.Commands, mask(c, key))
	}
	rep.Entries = countEntries(plan, key)
	// One sequence, stopped at the first refusal — and nothing committed
	// or saved.
	if err = d.apply(s, plan, key); err != nil {
		if errors.Is(err, ErrRejected) {
			rep.Said = err.Error()
		}
		return rep, err
	}
	// Where a change has to be committed to take effect, it is: until then
	// it is the device's candidate, and lost with the session.
	if d.commit != nil {
		if err = d.commit(s); err != nil {
			rep.Said = err.Error()
			return rep, err
		}
		rep.Committed = true
	}
	// Saved before the probe: the probe may fail harmlessly, while a key
	// that is not saved is the old one again after a restart.
	out, err := s.Run(d.save, goAhead)
	if err != nil || rejected(out) {
		rep.Said = tail(out)
		if err != nil {
			rep.Said = strings.TrimSpace(rep.Said + " " + err.Error())
		}
		return rep, ErrNotSaved
	}
	rep.Saved = true
	// The probe is best effort: a device that cannot be made to send a
	// login is still switched over, by the login that follows.
	if d.probe != nil {
		if probe := d.probe(plan, r.narrow); probe != "" {
			out, err := s.Run(probe, answer{})
			switch {
			case err != nil:
				rep.ProbeSaid = err.Error()
			case rejected(out):
				rep.ProbeSaid = tail(out)
			default:
				rep.Probed = true
			}
		}
	}
	return rep, nil
}

// Check is what Test found.
type Check struct {
	Platform Platform `json:"platform,omitempty"`
	// HostKey is the device's SSH host key: as accepted — or, when
	// HostKeyChanged, as presented and refused. Not for showing; its
	// fingerprint is.
	HostKey string `json:"-"`
	// Findings, each a reason the platform cannot change the key on this
	// device as things stand. A refused account or command is one: whoever
	// authorizes them on the device, usually this platform, has to allow
	// them.
	HostKeyChanged bool     `json:"host_key_changed"`
	LoginRefused   bool     `json:"login_refused"`
	Refused        []string `json:"refused"`
	// LivedWithout are the commands it can do without: only the one that
	// stops the device paging, which is answered instead.
	LivedWithout []string `json:"lived_without"`
	// Servers are the TACACS+ servers the device is configured with, each
	// with whether it is the platform's own; Entries is how many of them
	// are: nowhere to put a key when it is none.
	Servers []Server `json:"servers"`
	Entries int      `json:"entries"`
}

// platformServers is which of the device's servers the key goes into — and
// notes them all, each as the platform's or not, where the caller keeps
// what was found.
func platformServers(d driver, config string, ours Ours, note *Report) []string {
	found := d.servers(config)
	var targets []string
	for _, a := range found {
		mine := ours == nil || ours(found, a)
		note.Servers = append(note.Servers, Server{Address: a, Ours: mine})
		if mine {
			targets = append(targets, a)
		}
	}
	return targets
}

// Test logs in and looks, changing nothing: whether the platform can
// reach the device, what it is, whether the account may do what a change
// of key does, and which servers it has for the platform — the primary
// and any backup. What it finds is returned; err is for what stopped it
// finding out. With no Ours, every TACACS+ server the device has is taken
// to be the platform's.
func Test(ctx context.Context, t Target, ours Ours) (Check, error) {
	var c Check
	s, err := Connect(ctx, t)
	var mismatch HostKeyMismatch
	switch {
	case errors.As(err, &mismatch):
		c.HostKey, c.HostKeyChanged = mismatch.Key, true
		return c, nil
	case errors.Is(err, ErrLogin):
		c.LoginRefused = true
		return c, nil
	case err != nil:
		return c, err
	}
	defer s.Close()
	platform, err := whatIs(s)
	if err != nil {
		return c, err
	}
	c.Platform, c.HostKey = platform, s.HostKey()
	r, err := prepare(s, drivers[platform], t)
	c.LivedWithout = r.lived
	if err != nil {
		var no refusal
		if errors.As(err, &no) {
			c.Refused = []string{no.cmd}
			return c, nil
		}
		return c, err
	}
	var noted Report
	targets := platformServers(drivers[platform], r.config, ours, &noted)
	c.Servers = noted.Servers
	c.Entries = len(targets)
	return c, nil
}

// keyMark stands in for the key where only the plan's shape is wanted.
const keyMark = "\x00key\x00"

// ready is a session at the configuration the key goes into.
type ready struct {
	config string   // that configuration
	lived  []string // commands lived without: the one that stops paging
	narrow bool     // the device keeps a short line; a long command is not sent
}

// prepare gets a session as far as the configuration the key goes into:
// paging off, the line wide, privileged if need be, and that
// configuration. A command the device refused the account is ErrRejected
// — except the ones that can be done without, which are returned instead:
// paging is answered, a narrow line is kept.
func prepare(s *Session, d driver, t Target) (ready, error) {
	var r ready
	out, err := s.Run(d.pager, answer{})
	if err != nil {
		return r, err
	}
	if rejected(out) {
		r.lived = append(r.lived, d.pager)
	}
	r.narrow = true
	if d.width != "" {
		out, err = s.Run(d.width, answer{})
		if err != nil {
			return r, err
		}
		if rejected(out) {
			r.lived = append(r.lived, d.width)
		} else {
			r.narrow = false
		}
	}
	if d.enable {
		if err = s.enable(t.EnablePassword); err != nil {
			if errors.Is(err, ErrLogin) {
				err = refusal{cmd: "enable", said: "the enable password was refused"}
			}
			return r, err
		}
	}
	config, err := s.Run(d.read, answer{})
	if err != nil {
		return r, err
	}
	if rejected(config) {
		return r, refused(d.read, config, "")
	}
	r.config = config
	return r, nil
}

// whatIs asks the device what it is.
func whatIs(s *Session) (Platform, error) {
	version, _ := s.Run("show version", answer{})
	if p := Detect(version); p != "" {
		return p, nil
	}
	if version, err := s.Run("display version", answer{}); err == nil {
		if p := Detect(version); p != "" {
			return p, nil
		}
	}
	return "", fmt.Errorf("devmgmt: not a platform a key can be changed on: %s", firstLine(version))
}

// driver is how one platform is dealt with.
type driver struct {
	pager string // stops it paging; "" = nothing to do
	width string // makes its line long enough for any command; "" = no need
	// enable: the account may land unprivileged, and has to ask for
	// privileged mode.
	enable bool
	read   string // shows the configuration the key goes into
	// servers are the TACACS+ servers the device is configured with, in
	// the order its configuration lists them.
	servers func(config string) []string
	plan    func(config string, servers []string, key string) ([]string, error)
	// apply puts the plan into the device: its running configuration, or
	// the candidate it keeps one in.
	apply func(s *Session, plan []string, key string) error
	// commit makes what apply put in take effect, on a device that holds
	// its changes in a candidate until they are committed; nil where they
	// take effect as they are made.
	commit func(s *Session) error
	// save writes the running configuration where a restart finds it.
	save string
	// probe makes the device send a login; "" = it cannot be made to.
	probe func(plan []string, narrow bool) string
}

// keyAgain is the answer a configuration command gets: only the ASA's
// "Confirm the key:" has an answer, and it is the key again.
func keyAgain(key string) answer { return answer{hasKey: true, key: key} }

// refusal is a command the device did not take, with what it said.
type refusal struct{ cmd, said string }

func (r refusal) Error() string {
	return fmt.Sprintf("%v: %s: %s", ErrRejected, r.cmd, r.said)
}

func (refusal) Unwrap() error { return ErrRejected }

// refusedCommand is the command of a refusal in err.
func refusedCommand(err error) string {
	var r refusal
	if errors.As(err, &r) {
		return r.cmd
	}
	return ""
}

// refused is a command the device did not take, with what it said.
func refused(cmd, out, key string) error {
	return refusal{cmd: mask(cmd, key), said: tail(out)}
}

// inConfigMode runs the plan inside "configure terminal" on the Cisco
// platforms, stopping at the first refusal.
func inConfigMode(s *Session, plan []string, key string) error {
	run := func(cmd string, a answer) error {
		out, err := s.Run(cmd, a)
		if err != nil {
			return err
		}
		if rejected(out) {
			return refused(cmd, out, key)
		}
		return nil
	}
	if err := run("configure terminal", answer{}); err != nil {
		return err
	}
	for _, cmd := range plan {
		if err := run(cmd, keyAgain(key)); err != nil {
			_, _ = s.Run("end", answer{})
			return err
		}
	}
	return run("end", answer{})
}

var drivers = map[Platform]driver{
	IOS: {
		pager: "terminal length 0", enable: true,
		read:    "show running-config | include ^tacacs|^ address|^ port|^ timeout|^ key|^ single-connection",
		servers: iosServers, plan: planIOS, apply: inConfigMode,
		save: "write memory",
		probe: func(_ []string, _ bool) string {
			return "test aaa group tacacs+ " + probeUser + " " + probePassword() + " legacy"
		},
	},
	NXOS: {
		pager: "terminal length 0", enable: true,
		// NX-OS takes one word after include: the dot is the space.
		read:    "show running-config | include tacacs-server.host",
		servers: nxosServers, plan: planNXOS, apply: inConfigMode,
		save: "copy running-config startup-config",
		probe: func(_ []string, _ bool) string {
			return "test aaa group tacacs+ " + probeUser + " " + probePassword()
		},
	},
	ASA: {
		pager: "terminal pager 0", width: "terminal width 200", enable: true,
		read:    "show running-config | include ^aaa-server",
		servers: asaServers, plan: planASA, apply: inConfigMode,
		save: "write memory",
		probe: func(plan []string, narrow bool) string {
			// test aaa-server authentication GROUP host ADDRESS USER PASSWORD
			for _, m := range asaHost.FindAllStringSubmatch(strings.Join(plan, "\n"), -1) {
				cmd := fmt.Sprintf("test aaa-server authentication %s host %s %s %s", m[1], m[3], probeUser, probePassword())
				// On its 80-column line the ASA mangles a command past 70
				// characters.
				if !narrow || len(cmd) <= 66 {
					return cmd
				}
			}
			return ""
		},
	},
	Huawei: {
		pager:   "screen-length 0 temporary",
		read:    "display current-configuration | include hwtacacs",
		servers: huaweiServers, plan: planHuawei, apply: huaweiApply, commit: huaweiCommit,
		// No probe: VRP has no command to make it send a login in every
		// version. The next real login shows which key it uses.
		save: "save",
	},
}

// probeUser is the name of the account the probe logs in as. There is no
// such account: the login is bound to be refused, and is worth nothing.
const probeUser = model.ProbeUser

var (
	asaHost     = regexp.MustCompile(`^aaa-server (\S+) \(([^)]+)\) host (\S+)`)
	iosAddr     = regexp.MustCompile(`^ address (?:ipv4|ipv6) (\S+)`)
	nxosHost    = regexp.MustCompile(`^\s*tacacs-server host (\S+)`)
	hwTemplate  = regexp.MustCompile(`^hwtacacs(?:-| )server template (\S+)`)
	hwServer    = regexp.MustCompile(`^ hwtacacs(?:-| )server (?:authentication|authorization|accounting) (\S+)`)
	hwCipherKey = regexp.MustCompile(`shared-key cipher \S+`)
)

func lines(text string) []string { return strings.Split(clean(text), "\n") }

func has(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// unique adds an address once, in the order it comes.
func unique(out []string, address string) []string {
	if !has(out, address) {
		out = append(out, address)
	}
	return out
}

// iosServers: the named servers of current IOS ("tacacs server NAME" with
// an "address ipv4" line) and the "tacacs-server host" lines of older
// ones. A RADIUS server block has an address line too, and is not one.
func iosServers(config string) []string {
	var out []string
	inTacacs := false
	for _, line := range lines(config) {
		switch {
		case strings.HasPrefix(line, "tacacs server "):
			inTacacs = true
		case strings.HasPrefix(line, " "):
			if inTacacs {
				if m := iosAddr.FindStringSubmatch(line); m != nil {
					out = unique(out, m[1])
				}
			}
		default:
			inTacacs = false
		}
	}
	for _, line := range lines(config) {
		if f := strings.Fields(strings.TrimSpace(line)); len(f) >= 3 && f[0] == "tacacs-server" && f[1] == "host" {
			out = unique(out, f[2])
		}
	}
	return out
}

func nxosServers(config string) []string {
	var out []string
	for _, line := range lines(config) {
		if m := nxosHost.FindStringSubmatch(line); m != nil {
			out = unique(out, m[1])
		}
	}
	return out
}

var asaProtocol = regexp.MustCompile(`^aaa-server (\S+) protocol (\S+)`)

// asaTacacsGroups are the server groups that speak TACACS+; a RADIUS
// group has hosts too, and its secret is not this key.
func asaTacacsGroups(config string) map[string]bool {
	groups := map[string]bool{}
	for _, line := range lines(config) {
		if m := asaProtocol.FindStringSubmatch(line); m != nil && strings.HasPrefix(m[2], "tacacs") {
			groups[m[1]] = true
		}
	}
	return groups
}

func asaServers(config string) []string {
	groups := asaTacacsGroups(config)
	var out []string
	for _, line := range lines(config) {
		if m := asaHost.FindStringSubmatch(line); m != nil && groups[m[1]] {
			out = unique(out, m[3])
		}
	}
	return out
}

// huaweiServers: what the template's authentication, authorization and
// accounting lines name — a server to a line, the secondary server on a
// line of its own.
func huaweiServers(config string) []string {
	var out []string
	for _, line := range lines(config) {
		f := strings.Fields(line)
		if len(f) < 4 || !strings.HasPrefix(line, " ") || f[0] != "hwtacacs" && f[0] != "hwtacacs-server" ||
			f[1] != "server" || !has([]string{"authentication", "authorization", "accounting"}, f[2]) {
			continue
		}
		for _, tok := range f[3:] {
			if _, err := netip.ParseAddr(tok); err == nil {
				out = unique(out, tok)
			}
		}
	}
	return out
}

// planIOS puts the key into each entry for the addresses: the named
// servers of current IOS ("tacacs server NAME" with an "address ipv4"
// line), and the "tacacs-server host" lines of older ones, where the other
// options of the line are kept as they were.
func planIOS(config string, servers []string, key string) ([]string, error) {
	var cmds []string
	name, matched := "", false
	closing := func() {
		if name != "" && matched {
			cmds = append(cmds, "tacacs server "+name, "key "+key)
		}
		name, matched = "", false
	}
	for _, line := range lines(config) {
		switch {
		case strings.HasPrefix(line, "tacacs server "):
			closing()
			name = strings.TrimSpace(strings.TrimPrefix(line, "tacacs server "))
		case name != "" && strings.HasPrefix(line, " "):
			if m := iosAddr.FindStringSubmatch(line); m != nil && has(servers, m[1]) {
				matched = true
			}
		default:
			closing()
		}
	}
	closing()
	for _, line := range lines(config) {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "tacacs-server host ") {
			continue
		}
		f := strings.Fields(t)
		if len(f) < 3 || !has(servers, f[2]) {
			continue
		}
		// The other options stay; the key goes, to make room for the new one.
		var rest []string
		for i := 3; i < len(f); {
			if f[i] == "key" {
				i++
				if i < len(f) && (f[i] == "0" || f[i] == "6" || f[i] == "7") {
					i++
				}
				i++
				continue
			}
			rest = append(rest, f[i])
			i++
		}
		cmds = append(cmds, "tacacs-server host "+f[2]+" "+strings.Join(rest, " ")+" key "+key)
	}
	if len(cmds) == 0 {
		return nil, ErrNoEntry
	}
	return cmds, nil
}

// planNXOS: "tacacs-server host ADDRESS key ..."; its other options are
// lines of their own.
func planNXOS(config string, servers []string, key string) ([]string, error) {
	var cmds []string
	for _, line := range lines(config) {
		if m := nxosHost.FindStringSubmatch(line); m != nil && has(servers, m[1]) {
			cmds = append(cmds, "tacacs-server host "+m[1]+" key "+key)
		}
	}
	if len(cmds) == 0 {
		return nil, ErrNoEntry
	}
	return cmds, nil
}

// planASA: the entry is entered — "aaa-server NAME (interface) host
// ADDRESS" — and the key given on a line of its own. The one-line form
// would be longer than the ASA's 80 columns, which it mangles; and this
// leaves the entry's other settings as they are. Only a TACACS+ group's
// entries: a RADIUS group's hosts hold the RADIUS secret.
func planASA(config string, servers []string, key string) ([]string, error) {
	var cmds []string
	groups := asaTacacsGroups(config)
	for _, line := range lines(config) {
		if m := asaHost.FindStringSubmatch(line); m != nil && groups[m[1]] && has(servers, m[3]) {
			cmds = append(cmds, fmt.Sprintf("aaa-server %s (%s) host %s", m[1], m[2], m[3]), "key "+key)
		}
	}
	if len(cmds) == 0 {
		return nil, ErrNoEntry
	}
	return cmds, nil
}

// planHuawei: a template holds the servers, and the key — one for the
// template as a rule, or one on a server's own line. The plan is the whole
// way: system view, the template, and the key where the old one is.
func planHuawei(config string, servers []string, key string) ([]string, error) {
	ls := lines(config)
	var cmds []string
	for i, line := range ls {
		tpl := hwTemplate.FindStringSubmatch(line)
		if tpl == nil {
			continue
		}
		// "hwtacacs server" on current VRP, "hwtacacs-server" on older.
		sep := " "
		if strings.HasPrefix(line, "hwtacacs-server") {
			sep = "-"
		}
		// The template's own lines follow it, indented by one space.
		var addresses, keys []string
		for j := i + 1; j < len(ls) && strings.HasPrefix(ls[j], " ") && !strings.HasPrefix(ls[j], "  "); j++ {
			if srv := hwServer.FindStringSubmatch(ls[j]); srv != nil {
				addresses = append(addresses, srv[1])
			}
			if strings.Contains(ls[j], "shared-key") {
				keys = append(keys, ls[j])
			}
		}
		matches := false
		for _, a := range addresses {
			matches = matches || has(servers, a)
		}
		if !matches {
			continue
		}
		cmds = append(cmds, "system-view", "hwtacacs"+sep+"server template "+tpl[1])
		if len(keys) == 0 {
			cmds = append(cmds, "hwtacacs"+sep+"server shared-key cipher "+key)
			continue
		}
		for _, k := range keys {
			cmds = append(cmds, strings.TrimSpace(hwCipherKey.ReplaceAllString(k, "shared-key cipher "+key)))
		}
	}
	if len(cmds) == 0 {
		return nil, ErrNoEntry
	}
	return cmds, nil
}

// huaweiApply puts the plan into the device — the plan names every view
// it enters — and leaves it there: on current VRP (CloudEngine) a change
// sits in the session as a candidate until it is committed, and is lost
// with the session if it is not (verified live on a CE6800).
func huaweiApply(s *Session, plan []string, key string) error {
	run := func(cmd string, a answer) error {
		out, err := s.Run(cmd, a)
		if err != nil {
			return err
		}
		if rejected(out) {
			return refused(cmd, out, key)
		}
		return nil
	}
	if err := run(plan[0], answer{}); err != nil { // system view
		return err
	}
	// A "*" where the "~" would be: changes are waiting to be committed,
	// and they are not this one's — nobody may commit another's work.
	if strings.HasPrefix(s.Prompt(), "[*") {
		_, _ = s.Run("return", answer{})
		return ErrUncommitted
	}
	for _, cmd := range plan[1:] {
		if err := run(cmd, keyAgain(key)); err != nil {
			_, _ = s.Run("return", answer{})
			return err
		}
	}
	return nil
}

// huaweiCommit makes the change take effect, and leaves the views. On an
// older VRP there is no commit — the prompt shows no change waiting, the
// change is running already — and there is nothing to do.
func huaweiCommit(s *Session) error {
	if !strings.HasPrefix(s.Prompt(), "[*") {
		_, _ = s.Run("return", answer{})
		return nil
	}
	// Committed where it was made. Should this VRP not take that there,
	// leaving the view has it ask whether to commit what is waiting — in
	// words of its own ("[Y(yes)/N(no)/C(cancel)]") — and that is yes.
	inView := false
	if out, err := s.Run("commit", goAhead); err == nil && !rejected(out) {
		inView = true
	} else if err != nil && !errors.Is(err, ErrRejected) {
		return err
	}
	out, err := s.Run("return", goAhead)
	if err != nil || rejected(out) {
		return fmt.Errorf("%w: %s", ErrNotCommitted, tail(out))
	}
	if !inView && !strings.Contains(out, "Uncommitted configurations") {
		// Neither committed there nor asked about on the way out: what
		// was written is still only waiting.
		return fmt.Errorf("%w: the device takes no commit, and asks for none", ErrNotCommitted)
	}
	return nil
}

var (
	keyWord = regexp.MustCompile(`\bkey (?:[067] )?\S+`)
	// refusals are how the devices say no to a command. A line that is
	// only a caret marks the word that was refused.
	refusals = []string{
		"Invalid input", "% Invalid", "Incomplete command", "% Unrecognized", "Unknown command",
		"Unrecognized command found", "Wrong parameter found", "Incomplete command found",
		"Too many parameters", "Ambiguous command", "ERROR:", "Error:",
		"% Authorization failed", "Command authorization failed", "% Authorization denied",
		"% Permission denied",
	}
)

// mask keeps the key out of what is recorded: wherever a command gives
// one, and — for certain — wherever it gives this one.
func mask(cmd, key string) string {
	masked := keyWord.ReplaceAllStringFunc(cmd, func(found string) string {
		if found == "key cipher" || strings.HasPrefix(found, "key cipher ") {
			return found // Huawei's way of giving it, masked as a whole below
		}
		return "key ******"
	})
	masked = hwCipherKey.ReplaceAllString(masked, "shared-key cipher ******")
	if key != "" {
		masked = strings.ReplaceAll(masked, key, "******")
	}
	return masked
}

// rejected says whether the device refused something in out.
func rejected(out string) bool {
	for _, line := range lines(out) {
		t := strings.TrimSpace(line)
		if t == "^" {
			return true
		}
		for _, r := range refusals {
			if strings.HasPrefix(t, r) {
				return true
			}
		}
	}
	return false
}

// tail is the end of what the device said.
func tail(out string) string {
	ls := lines(out)
	if len(ls) > 6 {
		ls = ls[len(ls)-6:]
	}
	return strings.TrimSpace(strings.Join(ls, " | "))
}

func firstLine(text string) string {
	return strings.TrimSpace(strings.SplitN(clean(text), "\n", 2)[0])
}

// countEntries is how many commands of a plan carry the key.
func countEntries(plan []string, key string) int {
	n := 0
	for _, c := range plan {
		if strings.Contains(c, key) {
			n++
		}
	}
	return n
}

// probePassword is the password of the probe login: the account is not a
// real one, so it is worth nothing — and nothing worth anything is left
// in the device's log buffers.
func probePassword() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			b[i] = alphabet[i]
			continue
		}
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}
