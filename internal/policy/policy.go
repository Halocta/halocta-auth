// Package policy implements the authorization rule engine: ordered rules,
// first match wins, default deny (docs/design.md section 4.3). Rules may
// reference reusable entities (profiles, command sets, time ranges) which
// are resolved at compile time.
package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"halocta/internal/model"
)

// Request is the protocol-neutral input to policy evaluation.
type Request struct {
	Username       string
	UserGroups     []string
	EndpointGroups []string // Explicit endpoint memberships for this RADIUS request only.
	ADGroups       []model.ADGroupRef
	Device         string // device name, "" if unresolved
	DeviceEntry    string // the address entry a request matched by name, when it is not the device's own
	DeviceIP       string // request source address, "" if unknown
	DeviceGroups   []string
	Protocol       string // tacacs | radius
	RadiusSource   string // directory that resolved this RADIUS identity
	AccessPoint    string
	AccessSite     string
	SSID           string // Network name supplied by the RADIUS client.
	NASPortType    string
	AccessType     string
	RadiusMethod   string // PAP, EAP-TLS, MS-CHAPv2 or MAB as recorded by the sidecar
	Time           time.Time
	// UserLoc is the requesting user's time zone, for time windows set to
	// the user's zone (model.TimeZoneUser). nil when the user has none;
	// such a window then does not match instead of being evaluated in an
	// assumed zone.
	UserLoc *time.Location
}

// Step records one policy's evaluation for the chain (policy tester UI).
type Step struct {
	Policy  string `json:"policy"`
	Matched bool   `json:"matched"`
	Reason  string `json:"reason"` // why it was skipped, empty when matched
}

// Result is the outcome of evaluation.
type Result struct {
	HasCommandRules bool `json:"-"`
	Allowed         bool
	PolicyName      string        // matched policy; "" when nothing matched
	Outputs         model.Outputs // effective grants (profile resolved)
	Chain           []Step        `json:"chain"` // full evaluation order
}

// Engine evaluates immutable compiled policies.
type Engine struct {
	rules   []compiled
	Skipped []string // policies rejected at compile time, by name:reason
}

type compiled struct {
	p              model.Policy
	endpointScoped bool
	checks         []func(Request) string // one per rule: "" when it holds, else why not
	logic          *node                  // how the rules combine; nil = every rule
	deny           []*regexp.Regexp
	allow          []*regexp.Regexp
	cmdSet         *resolvedCommandSet
	tacacsProf     *model.TacacsProfile
	radius         *model.RadiusAttrs
}

type cmdEntry struct {
	permit bool
	re     *regexp.Regexp
}

type resolvedCommandSet struct {
	defaultPermit bool
	entries       []cmdEntry
}

// Refs carries the named entities policies may reference; all optional.
type Refs struct {
	Devices        []model.Device
	TacacsProfiles map[string]model.TacacsProfile
	RadiusProfiles map[string]model.RadiusProfile
	CommandSets    map[string]model.CommandSet
	TimeRanges     map[string]model.TimeRange
}

// New compiles policies and orders them by ascending priority (ties keep
// their relative order, then name).
func New(policies []model.Policy, refs Refs) *Engine {
	e := &Engine{}
	sorted := append([]model.Policy(nil), policies...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return sorted[i].Name < sorted[j].Name
	})
next:
	for _, p := range sorted {
		if !p.Enabled {
			continue
		}
		p = scopeToInventory(p, refs.Devices)
		c := compiled{p: p, endpointScoped: p.Match.UsesEndpointGroups()}
		var err error
		if c.deny, err = compileAnchored(p.Outputs.CmdDeny); err != nil {
			e.Skipped = append(e.Skipped, fmt.Sprintf("%s: cmd_deny: %v", p.Name, err))
			continue
		}
		if c.allow, err = compileAnchored(p.Outputs.CmdAllow); err != nil {
			e.Skipped = append(e.Skipped, fmt.Sprintf("%s: cmd_allow: %v", p.Name, err))
			continue
		}

		// Conditions: one check per rule, combined by the rule logic.
		rules := Conditions(p.Match)
		checks := make([]func(Request) string, len(rules))
		for i, r := range rules {
			check, skip := compileRule(r, refs, p.Name, i+1)
			if skip != "" {
				e.Skipped = append(e.Skipped, skip)
				continue next
			}
			checks[i] = check
		}
		logic, err := ParseLogic(p.Match.Logic, len(rules))
		if err != nil {
			e.Skipped = append(e.Skipped, fmt.Sprintf("%s: rule logic %q: %v", p.Name, p.Match.Logic, err))
			continue
		}
		c.checks, c.logic = checks, logic

		// Optional domain-specific profile references.
		if ref := p.Outputs.TacacsProfileRef; ref != "" {
			prof, ok := refs.TacacsProfiles[ref]
			if !ok {
				e.Skipped = append(e.Skipped, fmt.Sprintf("%s: unknown tacacs_profile %q", p.Name, ref))
				continue
			}
			c.tacacsProf = &prof
			if prof.CommandSet != "" {
				cs, ok := refs.CommandSets[prof.CommandSet]
				if !ok {
					e.Skipped = append(e.Skipped, fmt.Sprintf("%s: tacacs_profile %s: unknown command_set %q", p.Name, ref, prof.CommandSet))
					continue
				}
				rc, err := resolveCommandSet(cs)
				if err != nil {
					e.Skipped = append(e.Skipped, fmt.Sprintf("%s: command_set %s: %v", p.Name, cs.Name, err))
					continue
				}
				c.cmdSet = rc
			}
		}
		// A policy-level command set (ISE model: the rule picks the set)
		// overrides the one carried by the shell profile.
		if ref := p.Outputs.CommandSet; ref != "" {
			cs, ok := refs.CommandSets[ref]
			if !ok {
				e.Skipped = append(e.Skipped, fmt.Sprintf("%s: command_set %q", p.Name, ref))
				continue
			}
			rc, err := resolveCommandSet(cs)
			if err != nil {
				e.Skipped = append(e.Skipped, fmt.Sprintf("%s: command_set %s: %v", p.Name, ref, err))
				continue
			}
			c.cmdSet = rc
		}
		if ref := p.Outputs.RadiusProfileRef; ref != "" {
			prof, ok := refs.RadiusProfiles[ref]
			if !ok {
				e.Skipped = append(e.Skipped, fmt.Sprintf("%s: unknown radius_profile %q", p.Name, ref))
				continue
			}
			attrs := prof.Attrs()
			c.radius = &attrs
		}
		radius := c.radius
		if radius == nil {
			radius = p.Outputs.Radius
		}
		if radius != nil {
			if err := radius.Validate(); err != nil {
				e.Skipped = append(e.Skipped, fmt.Sprintf("%s: %v", p.Name, err))
				continue
			}
		}

		e.rules = append(e.rules, c)
	}
	return e
}

func resolveCommandSet(cs model.CommandSet) (*resolvedCommandSet, error) {
	rc := &resolvedCommandSet{defaultPermit: strings.EqualFold(cs.DefaultAction, "permit")}
	for _, entry := range cs.Entries {
		re, err := regexp.Compile("^(?:" + entry.Pattern + ")$")
		if err != nil {
			return nil, fmt.Errorf("%q: %w", entry.Pattern, err)
		}
		rc.entries = append(rc.entries, cmdEntry{permit: strings.EqualFold(entry.Action, "permit"), re: re})
	}
	return rc, nil
}

// compileAnchored wraps each expression as a full match ("^(?:expr)$"), so
// "show .*" matches whole commands and plain "reload" matches only the bare
// word.
func compileAnchored(exprs []string) ([]*regexp.Regexp, error) {
	if len(exprs) == 0 {
		return nil, nil
	}
	out := make([]*regexp.Regexp, 0, len(exprs))
	for _, e := range exprs {
		re, err := regexp.Compile("^(?:" + e + ")$")
		if err != nil {
			return nil, fmt.Errorf("%q: %w", e, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// Evaluate returns the first matching policy's verdict with the full
// evaluation chain; no match means default deny.
func (e *Engine) Evaluate(req Request) Result {
	res := Result{}
	for _, r := range e.rules {
		reason := r.matches(req)
		if reason != "" {
			res.Chain = append(res.Chain, Step{Policy: r.p.Name, Matched: false, Reason: reason})
			continue
		}
		res.Chain = append(res.Chain, Step{Policy: r.p.Name, Matched: true})
		res.Allowed = r.p.Allow
		res.PolicyName = r.p.Name
		res.Outputs = effectiveOutputs(r)
		res.HasCommandRules = r.cmdSet != nil || len(r.deny) > 0 || len(r.allow) > 0
		return res
	}
	return res
}

// effectiveOutputs merges resolved domain profiles over the inline outputs.
func effectiveOutputs(c compiled) model.Outputs {
	if c.tacacsProf == nil && c.radius == nil {
		return c.p.Outputs
	}
	o := model.Outputs{AccessType: c.p.Outputs.AccessType, MFA: c.p.Outputs.MFA, MaxWirelessDevices: c.p.Outputs.MaxWirelessDevices}
	if c.tacacsProf != nil {
		// Enable authentication uses the profile name to look up its
		// dedicated secret without copying that secret into the verdict.
		o.TacacsProfileRef = c.p.Outputs.TacacsProfileRef
		if c.tacacsProf.PrivLvl != nil {
			o.PrivLvl = c.tacacsProf.PrivLvl
		} else {
			o.PrivLvl = c.p.Outputs.PrivLvl
		}
		o.Args = c.tacacsProf.Args
		// Inline deny/allow apply only when no command set is attached.
		if c.cmdSet == nil {
			o.CmdDeny = c.p.Outputs.CmdDeny
			o.CmdAllow = c.p.Outputs.CmdAllow
		}
	} else {
		o.PrivLvl = c.p.Outputs.PrivLvl
		o.CmdDeny = c.p.Outputs.CmdDeny
		o.CmdAllow = c.p.Outputs.CmdAllow
	}
	if c.radius != nil {
		o.Radius = c.radius
	} else {
		o.Radius = c.p.Outputs.Radius
	}
	return o
}

// AllowCommand applies the matched policy's command rules to one command.
// Resolution order: attached command set (first entry wins), then inline
// deny, then inline allow-list.
func (e *Engine) AllowCommand(res Result, cmd string) bool {
	if !res.Allowed || cmd == "" {
		return false
	}
	for _, r := range e.rules {
		if r.p.Name != res.PolicyName {
			continue
		}
		if r.cmdSet != nil {
			// Deny entries always win over permits, matching the inline
			// list semantics; permits then decide, else the default.
			for _, entry := range r.cmdSet.entries {
				if !entry.permit && entry.re.MatchString(cmd) {
					return false
				}
			}
			for _, entry := range r.cmdSet.entries {
				if entry.permit && entry.re.MatchString(cmd) {
					return true
				}
			}
			return r.cmdSet.defaultPermit
		}
		for _, re := range r.deny {
			if re.MatchString(cmd) {
				return false
			}
		}
		if len(r.allow) == 0 {
			return true
		}
		for _, re := range r.allow {
			if re.MatchString(cmd) {
				return true
			}
		}
		return false
	}
	return false
}

// PrivLvl resolves the effective privilege level for a shell login.
func PrivLvl(res Result) int {
	if res.Outputs.PrivLvl != nil {
		return *res.Outputs.PrivLvl
	}
	return 1 // user level
}

// matches returns "" when the request satisfies the rule's conditions,
// otherwise a short skip reason.
func (c *compiled) matches(req Request) string {
	if c.endpointScoped && req.Protocol != "radius" {
		return "终端组仅适用于 RADIUS"
	}
	failed := make([]string, len(c.checks)) // "" where the rule holds
	for i, check := range c.checks {
		failed[i] = check(req)
	}
	if c.logic == nil {
		// No logic written: every rule, and the first one to fail says why.
		for _, why := range failed {
			if why != "" {
				return why
			}
		}
		return ""
	}
	used := map[int]bool{}
	c.logic.rules(used)
	holds := make([]bool, len(failed))
	for i := range failed {
		holds[i] = failed[i] == "" || !used[i+1] // a rule the logic never names cannot fail it
	}
	if c.logic.eval(holds) {
		return ""
	}
	var parts []string
	for i, why := range failed {
		if used[i+1] && why != "" {
			parts = append(parts, fmt.Sprintf("规则 %d %s", i+1, why))
		}
	}
	return fmt.Sprintf("条件逻辑 %s 未满足：%s", c.logic, strings.Join(parts, "、"))
}

// matchAny: an empty selector is a wildcard; otherwise any entry must equal
// one of the values (for group selectors, set intersection).
func matchAny(selector []string, values ...string) bool {
	if len(selector) == 0 {
		return true
	}
	for _, s := range selector {
		for _, v := range values {
			if s == v {
				return true
			}
		}
	}
	return false
}

// matchDeviceIPs matches the request source address against a list of IPs
// or CIDR ranges. An empty selector is a wildcard.
func matchDeviceIPs(selector []string, ip string) bool {
	if len(selector) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, s := range selector {
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil && p.Contains(addr) {
				return true
			}
		} else if a, err := netip.ParseAddr(s); err == nil && a == addr {
			return true
		}
	}
	return false
}

// --- time windows ---

type window struct {
	days  [7]bool // Sunday..Saturday, matching time.Weekday
	start int     // minutes since midnight
	end   int
	// loc is the zone the window is expressed in (UTC unless named);
	// userZone means it is the requesting user's zone instead, passed to
	// contains per request.
	loc      *time.Location
	userZone bool
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

func parseWindow(tw model.TimeWindow) (*window, error) {
	w := &window{loc: time.UTC}
	switch {
	case tw.TZ == model.TimeZoneUser:
		w.loc, w.userZone = nil, true
	case tw.TZ != "":
		loc, err := time.LoadLocation(tw.TZ)
		if err != nil {
			return nil, fmt.Errorf("bad tz %q: %w", tw.TZ, err)
		}
		w.loc = loc
	}
	var err error
	if w.start, err = parseHHMM(tw.Start); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	if w.end, err = parseHHMM(tw.End); err != nil {
		return nil, fmt.Errorf("end: %w", err)
	}
	if len(tw.Weekdays) == 0 {
		for i := range w.days {
			w.days[i] = true
		}
	} else {
		for _, d := range tw.Weekdays {
			wd, ok := weekdays[strings.ToLower(d)]
			if !ok {
				return nil, fmt.Errorf("bad weekday %q", d)
			}
			w.days[wd] = true
		}
	}
	return w, nil
}

func parseHHMM(s string) (int, error) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("bad time %q (want HH:MM)", s)
	}
	return h*60 + m, nil
}

// contains reports whether t falls inside the window. userLoc is the
// requesting user's zone, used only by windows set to it; nil then means
// the user has no zone, which never matches.
func (w *window) contains(t time.Time, userLoc *time.Location) bool {
	loc := w.loc
	if w.userZone {
		if userLoc == nil {
			return false
		}
		loc = userLoc
	}
	local := t.In(loc)
	mins := local.Hour()*60 + local.Minute()
	overnight := w.start > w.end
	// For an overnight window (e.g. 22:00-06:00) the small-hours part
	// belongs to the evening it started from: Wednesday 02:00 is still
	// "Tuesday night", so the weekday filter is checked against that day.
	day := local.Weekday()
	if overnight && mins < w.end {
		day = (day + 6) % 7
	}
	if !w.days[day] {
		return false
	}
	if !overnight {
		return mins >= w.start && mins < w.end
	}
	return mins >= w.start || mins < w.end
}

// PolicyNameOr returns the matched policy name or the fallback.
func (r Result) PolicyNameOr(fallback string) string {
	if r.PolicyName == "" {
		return fallback
	}
	return r.PolicyName
}
