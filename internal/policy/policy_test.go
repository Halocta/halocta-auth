package policy

import (
	"encoding/json"
	"testing"
	"time"

	"halocta/internal/model"
	"strings"
)

func priv(i int) *int { return &i }

func allowNetadmin() model.Policy {
	return model.Policy{
		Name: "netadmins", Priority: 10, Enabled: true, Allow: true,
		Match:   model.Match{UserGroups: []string{"netadmins"}, Protocol: "tacacs"},
		Outputs: model.Outputs{PrivLvl: priv(15), CmdDeny: []string{"conf.*", "reload"}},
	}
}

func baseReq() Request {
	return Request{Username: "alice", UserGroups: []string{"netadmins"}, Protocol: "tacacs", Time: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)}
}

func TestDefaultDenyWhenNothingMatches(t *testing.T) {
	e := New([]model.Policy{allowNetadmin()}, Refs{})
	res := e.Evaluate(Request{Username: "mallory", Protocol: "tacacs"})
	if res.Allowed || res.PolicyName != "" {
		t.Fatal("no matching policy must deny")
	}
	if len(res.Chain) != 1 || res.Chain[0].Matched {
		t.Fatalf("chain = %+v", res.Chain)
	}
}

func TestChainRecordsSkipReasons(t *testing.T) {
	low := model.Policy{Name: "readers", Priority: 5, Enabled: true, Allow: true,
		Match: model.Match{UserGroups: []string{"readers"}}}
	e := New([]model.Policy{allowNetadmin(), low}, Refs{})
	res := e.Evaluate(baseReq())
	if res.PolicyName != "netadmins" {
		t.Fatalf("policy = %s, want netadmins", res.PolicyName)
	}
	if len(res.Chain) != 2 || res.Chain[0].Policy != "readers" || res.Chain[0].Matched {
		t.Fatalf("chain = %+v", res.Chain)
	}
	if res.Chain[0].Reason == "" {
		t.Fatal("skip reason missing")
	}
}

func TestGroupIntersectionAndProtocolFilter(t *testing.T) {
	e := New([]model.Policy{allowNetadmin()}, Refs{})
	req := baseReq()
	req.UserGroups = []string{"readers", "netadmins"}
	if res := e.Evaluate(req); !res.Allowed {
		t.Fatal("multi-group user should match")
	}
	req = baseReq()
	req.Protocol = "radius"
	if res := e.Evaluate(req); res.Allowed {
		t.Fatal("radius must not match tacacs policy")
	}
}

func TestFirstMatchWinsByPriority(t *testing.T) {
	lowPriv := model.Policy{Name: "restrict", Priority: 5, Enabled: true, Allow: true,
		Match: model.Match{Usernames: []string{"alice"}}, Outputs: model.Outputs{PrivLvl: priv(5)}}
	e := New([]model.Policy{lowPriv, allowNetadmin()}, Refs{})
	res := e.Evaluate(baseReq())
	if res.PolicyName != "restrict" || PrivLvl(res) != 5 {
		t.Fatalf("policy=%s priv=%d", res.PolicyName, PrivLvl(res))
	}
}

func TestAllowCommand(t *testing.T) {
	e := New([]model.Policy{allowNetadmin()}, Refs{})
	res := e.Evaluate(baseReq())
	cases := []struct {
		cmd  string
		want bool
	}{
		{"show version", true},
		{"reload", false},
		{"configure terminal", false},
		{"reloaded", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := e.AllowCommand(res, tc.cmd); got != tc.want {
			t.Errorf("AllowCommand(%q) = %v, want %v", tc.cmd, got, tc.want)
		}
	}
}

func TestOvernightWindow(t *testing.T) {
	e := New([]model.Policy{{
		Name: "night", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Time: &model.TimeWindow{Start: "22:00", End: "06:00"}},
	}}, Refs{})
	night := time.Date(2026, 11, 16, 23, 15, 0, 0, time.UTC)
	day := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	if !e.Evaluate(Request{Time: night}).Allowed {
		t.Error("night rejected")
	}
	if e.Evaluate(Request{Time: day}).Allowed {
		t.Error("day accepted")
	}
}

// --- M5: reusable entities ---

func sampleRefs() Refs {
	return Refs{
		CommandSets: map[string]model.CommandSet{
			"ops-commands": {
				Name: "ops-commands", DefaultAction: "deny",
				Entries: []model.CommandRule{
					{Action: "permit", Pattern: "show .*"},
					{Action: "deny", Pattern: "show running-config secret"},
					{Action: "permit", Pattern: "ping .*"},
				},
			},
		},
		TacacsProfiles: map[string]model.TacacsProfile{
			"netadmin-profile": {
				Name: "netadmin-profile", PrivLvl: priv(15), CommandSet: "ops-commands",
				IdleTimeout: "30",
			},
		},
		RadiusProfiles: map[string]model.RadiusProfile{
			"wired-access": {Name: "wired-access", VLAN: "100", SessionTimeout: "3600"},
		},
		TimeRanges: map[string]model.TimeRange{
			"office-hours": {Name: "office-hours", Start: "09:00", End: "18:00",
				Weekdays: []string{"mon", "tue", "wed", "thu", "fri"}},
		},
	}
}

func TestProfileReferenceResolution(t *testing.T) {
	p := model.Policy{
		Name: "via-profile", Priority: 1, Enabled: true, Allow: true,
		Match:   model.Match{UserGroups: []string{"netadmins"}},
		Outputs: model.Outputs{TacacsProfileRef: "netadmin-profile"},
	}
	e := New([]model.Policy{p}, sampleRefs())
	res := e.Evaluate(baseReq())
	if !res.Allowed || res.PolicyName != "via-profile" {
		t.Fatalf("result = %+v", res)
	}
	if PrivLvl(res) != 15 {
		t.Fatalf("priv = %d, profile not applied", PrivLvl(res))
	}
	if res.Outputs.Radius != nil {
		t.Fatalf("tacacs profile leaked radius attrs: %+v", res.Outputs.Radius)
	}
	// Command set: first entry wins, deny beats by position.
	if !e.AllowCommand(res, "show ip interface") {
		t.Error("show ip interface should be permitted")
	}
	if e.AllowCommand(res, "show running-config secret") {
		t.Error("positioned deny should win")
	}
	if e.AllowCommand(res, "reload") {
		t.Error("unmatched command falls to default deny")
	}
	if !e.AllowCommand(res, "ping 10.0.0.1") {
		t.Error("ping entry should permit")
	}
}

func TestUnknownReferencesSkipPolicy(t *testing.T) {
	p := model.Policy{Name: "bad", Priority: 1, Enabled: true, Allow: true,
		Outputs: model.Outputs{TacacsProfileRef: "ghost"}}
	e := New([]model.Policy{p}, sampleRefs())
	if len(e.Skipped) != 1 {
		t.Fatalf("Skipped = %v", e.Skipped)
	}
	if e.Evaluate(baseReq()).Allowed {
		t.Fatal("policy with broken ref must not apply")
	}
}

func TestTimeRangeReference(t *testing.T) {
	p := model.Policy{Name: "office", Priority: 1, Enabled: true, Allow: true,
		Match: model.Match{TimeRangeRef: "office-hours"}}
	e := New([]model.Policy{p}, sampleRefs())
	// 2026-11-16 is a Monday; window is 09:00-18:00 UTC (empty TZ).
	if e.Evaluate(Request{Time: time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)}).Allowed == false {
		t.Error("Monday 10:00 UTC should be inside")
	}
	if e.Evaluate(Request{Time: time.Date(2026, 11, 16, 20, 0, 0, 0, time.UTC)}).Allowed {
		t.Error("Monday 20:00 UTC should be outside")
	}
	if e.Evaluate(Request{Time: time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)}).Allowed {
		t.Error("Saturday should be outside")
	}
}

func TestRadiusProfileReference(t *testing.T) {
	p := model.Policy{Name: "wired", Priority: 1, Enabled: true, Allow: true,
		Match:   model.Match{UserGroups: []string{"netadmins"}, Protocol: "radius"},
		Outputs: model.Outputs{RadiusProfileRef: "wired-access"},
	}
	e := New([]model.Policy{p}, sampleRefs())
	res := e.Evaluate(Request{Username: "alice", UserGroups: []string{"netadmins"}, Protocol: "radius"})
	if !res.Allowed {
		t.Fatal("radius policy denied")
	}
	if res.Outputs.Radius == nil || res.Outputs.Radius.VLAN != "100" || res.Outputs.Radius.SessionTimeout != "3600" {
		t.Fatalf("radius attrs = %+v", res.Outputs.Radius)
	}
}

func TestCommandSetInlinePrecedence(t *testing.T) {
	// When a profile has a command set, inline deny/allow are ignored.
	p := model.Policy{Name: "mixed", Priority: 1, Enabled: true, Allow: true,
		Match:   model.Match{UserGroups: []string{"netadmins"}},
		Outputs: model.Outputs{TacacsProfileRef: "netadmin-profile", CmdDeny: []string{"ping.*"}},
	}
	e := New([]model.Policy{p}, sampleRefs())
	res := e.Evaluate(baseReq())
	if !e.AllowCommand(res, "ping 8.8.8.8") {
		t.Fatal("inline deny must not override the attached command set")
	}
}

func TestResultChainJSON(t *testing.T) {
	e := New([]model.Policy{allowNetadmin()}, Refs{})
	res := e.Evaluate(baseReq())
	raw, err := json.Marshal(res)
	if err != nil || len(raw) < 20 {
		t.Fatalf("chain not serializable: %v %s", err, raw)
	}
}

// TestWindowBoundaries covers the pieces the overnight test does not:
// weekday filters, non-UTC time zones and the minute edges (start
// inclusive, end exclusive).
func TestWindowBoundaries(t *testing.T) {
	mk := func(tw model.TimeWindow) *Engine {
		return New([]model.Policy{{
			Name: "timed", Priority: 10, Enabled: true, Allow: true,
			Match: model.Match{Time: &tw},
		}}, Refs{})
	}
	// Tuesday 10:30 CST == 02:30 UTC.
	noon := time.Date(2026, 11, 24, 10, 30, 0, 0, time.FixedZone("CST", 8*3600))

	if e := mk(model.TimeWindow{Start: "10:30", End: "11:00", TZ: "Asia/Shanghai"}); !e.Evaluate(Request{Time: noon}).Allowed {
		t.Error("start minute must be inclusive")
	}
	if e := mk(model.TimeWindow{Start: "10:00", End: "10:30", TZ: "Asia/Shanghai"}); e.Evaluate(Request{Time: noon}).Allowed {
		t.Error("end minute must be exclusive")
	}
	if e := mk(model.TimeWindow{Weekdays: []string{"mon"}, Start: "00:00", End: "23:59"}); e.Evaluate(Request{Time: noon}).Allowed {
		t.Error("weekday filter must exclude other days")
	}
	// A matching weekday passes (all-day window on Tuesdays).
	if e := mk(model.TimeWindow{Weekdays: []string{"tue"}, Start: "00:00", End: "23:59"}); !e.Evaluate(Request{Time: noon}).Allowed {
		t.Error("matching weekday must pass")
	}
	// A weekdays-only window is malformed: start/end are required.
	wdOnly := New([]model.Policy{{
		Name: "wd", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Time: &model.TimeWindow{Weekdays: []string{"tue"}}},
	}}, Refs{})
	if len(wdOnly.Skipped) == 0 {
		t.Error("weekdays-only window must skip the rule (start/end required)")
	}
	// The engine evaluates in UTC when no tz is given: 10:30 CST = 02:30 UTC.
	if e := mk(model.TimeWindow{Start: "10:00", End: "11:00"}); e.Evaluate(Request{Time: noon}).Allowed {
		t.Error("window without tz must evaluate in UTC, not the caller's zone")
	}
	if e := mk(model.TimeWindow{Start: "10:00", End: "11:00", TZ: "Asia/Shanghai"}); !e.Evaluate(Request{Time: noon}).Allowed {
		t.Error("window with tz must evaluate in that zone")
	}
	bad := New([]model.Policy{{
		Name: "bad", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Time: &model.TimeWindow{Start: "25:00", End: "01:00"}},
	}}, Refs{})
	if len(bad.Skipped) == 0 {
		t.Error("malformed window must skip the rule, not silently compile")
	}
}

// TestOvernightWeekday: an overnight window's small-hours part belongs to
// the evening it started from — Wednesday 02:00 is still "Tuesday night",
// so a Tuesdays-only 22:00-06:00 window must admit it.
func TestOvernightWeekday(t *testing.T) {
	e := New([]model.Policy{{
		Name: "tue-night", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Time: &model.TimeWindow{
			Weekdays: []string{"tue"}, Start: "22:00", End: "06:00", TZ: "Asia/Shanghai"}},
	}}, Refs{})
	cst := time.FixedZone("CST", 8*3600)
	at := func(d, h, m int) bool {
		return e.Evaluate(Request{Time: time.Date(2026, 11, d, h, m, 0, 0, cst)}).Allowed
	}
	for _, tc := range []struct {
		day, hour, min int
		want           bool
		why            string
	}{
		{24, 23, 0, true, "Tuesday evening, inside the window"}, // Tue 24 Nov 2026
		{25, 2, 0, true, "Wednesday small hours = Tuesday night's window"},
		{25, 7, 0, false, "Wednesday morning, after the window ended"},
		{25, 23, 0, false, "Wednesday evening is not a listed day"},
	} {
		if got := at(tc.day, tc.hour, tc.min); got != tc.want {
			t.Errorf("%s: allowed=%v, want %v", tc.why, got, tc.want)
		}
	}
}

// TestUserZoneWindow: a window set to the user's zone (model.TimeZoneUser)
// is evaluated in the zone carried by the request — the same instant
// admits a user in one zone and refuses one in another. Without a zone the
// window does not match instead of falling back to an assumed one, while a
// window in a named zone keeps that zone whatever the user's is.
func TestUserZoneWindow(t *testing.T) {
	// 10:30 UTC is 18:30 in Shanghai and 05:30 in New York: outside a
	// 09:00-18:00 window in both, inside it in UTC.
	at := time.Date(2026, 11, 24, 10, 30, 0, 0, time.UTC)
	inline := New([]model.Policy{{
		Name: "hours", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Time: &model.TimeWindow{Start: "09:00", End: "18:00", TZ: model.TimeZoneUser}},
	}}, Refs{})
	named := New([]model.Policy{{
		Name: "hours", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{TimeRangeRef: "office"},
	}}, Refs{TimeRanges: map[string]model.TimeRange{
		"office": {Name: "office", Start: "09:00", End: "18:00", TZ: model.TimeZoneUser},
	}})
	if len(named.Skipped) != 0 {
		t.Fatalf("named user-zone range skipped: %v", named.Skipped)
	}
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*Engine{"inline window": inline, "named time range": named} {
		if e.Evaluate(Request{Time: at, UserLoc: shanghai}).Allowed {
			t.Errorf("%s: 18:30 Shanghai admitted to a 09:00-18:00 window", name)
		}
		if !e.Evaluate(Request{Time: at, UserLoc: time.UTC}).Allowed {
			t.Errorf("%s: 10:30 UTC refused by a 09:00-18:00 window", name)
		}
		res := e.Evaluate(Request{Time: at})
		if res.Allowed {
			t.Errorf("%s: admitted without knowing the user's zone", name)
		}
		if len(res.Chain) != 1 || res.Chain[0].Reason != "用户未设置时区" {
			t.Errorf("%s: chain = %+v, want the missing-zone reason", name, res.Chain)
		}
	}
	fixed := New([]model.Policy{{
		Name: "utc-hours", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Time: &model.TimeWindow{Start: "09:00", End: "18:00", TZ: "UTC"}},
	}}, Refs{})
	if !fixed.Evaluate(Request{Time: at, UserLoc: shanghai}).Allowed {
		t.Error("a window in a named zone must ignore the user's zone")
	}
}

// TestRuleLogic: the rules are numbered and the logic says how they
// combine, so "(admins AND the core switches) OR zoe at night" is written
// as "(1 and 2) or (3 and 4)" and means exactly that.
func TestRuleLogic(t *testing.T) {
	refs := Refs{TimeRanges: map[string]model.TimeRange{
		"night": {Name: "night", Start: "22:00", End: "06:00"},
	}}
	e := New([]model.Policy{{
		Name: "core-admins-or-zoe", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{
			Logic: "(1 and 2) or (3 and 4)",
			Rules: []model.Condition{
				{Field: "user_groups", Values: []string{"admins"}},
				{Field: "device_groups", Values: []string{"core"}},
				{Field: "usernames", Values: []string{"zoe"}},
				{Field: "time_range", Values: []string{"night"}},
			},
		},
	}}, refs)
	if len(e.Skipped) != 0 {
		t.Fatalf("policy skipped: %v", e.Skipped)
	}
	noon := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	night := time.Date(2026, 11, 24, 23, 0, 0, 0, time.UTC)
	req := func(user string, groups, devGroups []string, at time.Time) Request {
		return Request{Username: user, UserGroups: groups, DeviceGroups: devGroups, Protocol: "tacacs", Time: at}
	}
	admins, core := []string{"admins"}, []string{"core"}
	for _, tc := range []struct {
		name string
		req  Request
		want bool
	}{
		{"an admin on a core switch: rules 1 and 2", req("kim", admins, core, noon), true},
		{"an admin elsewhere, and not zoe at night", req("kim", admins, []string{"branch"}, noon), false},
		{"zoe at night: rules 3 and 4", req("zoe", nil, nil, night), true},
		{"zoe at noon, outside rule 4", req("zoe", nil, nil, noon), false},
	} {
		res := e.Evaluate(tc.req)
		if res.Allowed != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.name, res.Allowed, tc.want)
		}
	}
	// When it does not match, the reason says which named rules failed.
	res := e.Evaluate(req("zoe", nil, nil, noon))
	if reason := res.Chain[0].Reason; !strings.HasPrefix(reason, "条件逻辑 (1 and 2) or (3 and 4) 未满足") || !strings.Contains(reason, "规则 1 用户组不匹配") || !strings.Contains(reason, "规则 4 不在生效时段") {
		t.Errorf("reason = %q, want the logic and the failing rules", reason)
	}
}

// TestRuleLogicOperators: parentheses write any combination as it reads,
// nested as deep as needed; and binds tighter than or; a rule the logic
// never names takes no part; one kind of condition may be several rules.
func TestRuleLogicOperators(t *testing.T) {
	at := time.Date(2026, 11, 24, 23, 0, 0, 0, time.UTC) // inside "night"
	refs := Refs{TimeRanges: map[string]model.TimeRange{
		"night": {Name: "night", Start: "22:00", End: "06:00"},
	}}
	// 1 admins, 2 a core switch, 3 TACACS, 4 at night.
	rules := []model.Condition{
		{Field: "user_groups", Values: []string{"admins"}},
		{Field: "device_groups", Values: []string{"core"}},
		{Field: "protocol", Values: []string{"tacacs"}},
		{Field: "time_range", Values: []string{"night"}},
	}
	req := func(user string, groups, devGroups []string, protocol string) Request {
		return Request{Username: user, UserGroups: groups, DeviceGroups: devGroups, Protocol: protocol, Time: at}
	}
	admins, core, others, branch := []string{"admins"}, []string{"core"}, []string{"others"}, []string{"branch"}

	for _, tc := range []struct {
		name  string
		logic string
		cases []struct {
			name string
			req  Request
			want bool
		}
	}{
		{
			"(1 or 2) and 3",
			"(1 or 2) and 3",
			[]struct {
				name string
				req  Request
				want bool
			}{
				{"an admin over TACACS", req("kim", admins, branch, "tacacs"), true},
				{"anyone on a core switch over TACACS", req("kim", others, core, "tacacs"), true},
				{"neither", req("kim", others, branch, "tacacs"), false},
				{"an admin over RADIUS", req("kim", admins, core, "radius"), false},
			},
		},
		{
			"1 and (2 or (3 and 4)) — nested twice",
			"1 and (2 or (3 and 4))",
			[]struct {
				name string
				req  Request
				want bool
			}{
				{"an admin on a core switch over RADIUS (2)", req("kim", admins, core, "radius"), true},
				{"an admin elsewhere over TACACS at night (3 and 4)", req("kim", admins, branch, "tacacs"), true},
				{"an admin elsewhere over RADIUS", req("kim", admins, branch, "radius"), false},
				{"not an admin, even though the rest holds", req("kim", others, core, "tacacs"), false},
			},
		},
		{
			"3 — a rule the logic never names takes no part",
			"3",
			[]struct {
				name string
				req  Request
				want bool
			}{
				{"anyone over TACACS", req("kim", others, branch, "tacacs"), true},
				{"anyone over RADIUS", req("kim", admins, core, "radius"), false},
			},
		},
		{
			"1 or 2 and 3 — and binds tighter than or",
			"1 or 2 and 3",
			[]struct {
				name string
				req  Request
				want bool
			}{
				{"an admin over RADIUS (1 alone)", req("kim", admins, branch, "radius"), true},
				{"a core switch over TACACS (2 and 3)", req("kim", others, core, "tacacs"), true},
				{"a core switch over RADIUS", req("kim", others, core, "radius"), false},
			},
		},
	} {
		e := New([]model.Policy{{
			Name: "p", Priority: 10, Enabled: true, Allow: true,
			Match: model.Match{Logic: tc.logic, Rules: rules},
		}}, refs)
		if len(e.Skipped) != 0 {
			t.Fatalf("%s: policy skipped: %v", tc.name, e.Skipped)
		}
		for _, c := range tc.cases {
			if got := e.Evaluate(c.req).Allowed; got != c.want {
				t.Errorf("%s / %s: allowed = %v, want %v", tc.name, c.name, got, c.want)
			}
		}
	}

	// The same kind of condition can be several rules.
	twoNames := New([]model.Policy{{
		Name: "zoe-or-kim", Priority: 10, Enabled: true, Allow: true,
		Match: model.Match{Logic: "1 or 2", Rules: []model.Condition{
			{Field: "usernames", Values: []string{"zoe"}},
			{Field: "usernames", Values: []string{"kim"}},
		}},
	}}, Refs{})
	for user, want := range map[string]bool{"zoe": true, "kim": true, "mallory": false} {
		if got := twoNames.Evaluate(Request{Username: user}).Allowed; got != want {
			t.Errorf("two username rules: %s allowed = %v, want %v", user, got, want)
		}
	}
}

// TestParseLogic: what reads, what does not, and how an expression is
// written back.
func TestParseLogic(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want string // the canonical form, or "" for an error
	}{
		{"", ""},
		{"1", "1"},
		{"1 and 3", "1 and 3"},
		{"1 AND 3", "1 and 3"},
		{"1 && 3", "1 and 3"},
		{"1 且 3 或 2", "(1 and 3) or 2"},
		{"（1 或 2）且 3", "(1 or 2) and 3"}, // full-width parentheses, as a Chinese IME writes them
		{"（　1　或　2　）且　3", "(1 or 2) and 3"},
		{"(1 or 2) and 3", "(1 or 2) and 3"},
		{"1 and 2 or 3", "(1 and 2) or 3"},
		{"1 or 2 and 3", "1 or (2 and 3)"},
		{"1 and (2 or (3 and 4))", "1 and (2 or (3 and 4))"},
		{"1 and 2 and 3", "1 and 2 and 3"}, // a run of one operator stays flat
		{"((1))", "1"},
		{"1 and", ""},
		{"and 1", ""},
		{"(1 or 2", ""},
		{"1 or 2)", ""},
		{"1 xor 2", ""},
		{"0", ""},
		{"9", ""},
		{"(1 and", ""},
	} {
		n, err := ParseLogic(tc.expr, 4)
		if tc.want == "" && tc.expr != "" {
			if err == nil {
				t.Errorf("%q: parsed as %q, want an error", tc.expr, n)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.expr, err)
			continue
		}
		if got := ""; n == nil {
			if tc.expr != "" {
				t.Errorf("%q: empty", tc.expr)
			}
		} else if got = n.String(); got != tc.want {
			t.Errorf("%q: written back as %q, want %q", tc.expr, got, tc.want)
		}
	}
}

// TestRuleLogicSkipped: a rule that cannot be compiled, or a logic that
// does not read, takes the policy out of the engine instead of widening
// it. A policy with no conditions at all is still the usual "any request".
func TestRuleLogicSkipped(t *testing.T) {
	for _, tc := range []struct {
		name  string
		match model.Match
		want  string
	}{
		{"unknown time range", model.Match{Rules: []model.Condition{{Field: "time_range", Values: []string{"gone"}}}}, "unknown time_range"},
		{"malformed time", model.Match{Rules: []model.Condition{{Field: "time", Time: &model.TimeWindow{Start: "25:00", End: "01:00"}}}}, "time:"},
		{"rule without a value", model.Match{Rules: []model.Condition{{Field: "user_groups"}}}, "rule 1: no value"},
		{"unknown field", model.Match{Rules: []model.Condition{{Field: "colour", Values: []string{"blue"}}}}, "unknown field"},
		{"logic does not read", model.Match{Rules: []model.Condition{{Field: "protocol", Values: []string{"tacacs"}}}, Logic: "1 and"}, "rule logic"},
		{"logic names a rule that is not there", model.Match{Rules: []model.Condition{{Field: "protocol", Values: []string{"tacacs"}}}, Logic: "1 or 9"}, "rule 9 does not exist"},
		{"logic without any rule", model.Match{Logic: "1"}, "rule 1 does not exist"},
	} {
		e := New([]model.Policy{{Name: "p", Priority: 10, Enabled: true, Allow: true, Match: tc.match}}, Refs{})
		if len(e.Skipped) != 1 || !strings.Contains(e.Skipped[0], tc.want) {
			t.Errorf("%s: skipped = %v, want a reason containing %q", tc.name, e.Skipped, tc.want)
		}
	}
	if e := New([]model.Policy{{Name: "any", Priority: 10, Enabled: true, Allow: true}}, Refs{}); !e.Evaluate(Request{}).Allowed {
		t.Error("a policy without conditions no longer matches everything")
	}
}

// TestConditionsLegacyShape: a match stored the old way reads as one rule
// per set field, every one required, with the reasons as before.
func TestConditionsLegacyShape(t *testing.T) {
	m := model.Match{Protocol: "tacacs", UserGroups: []string{"admins"}, DeviceIPs: []string{"10.0.0.0/24"}}
	got := Conditions(m)
	want := []model.Condition{
		{Field: "user_groups", Values: []string{"admins"}},
		{Field: "device_ips", Values: []string{"10.0.0.0/24"}},
		{Field: "protocol", Values: []string{"tacacs"}},
	}
	if len(got) != len(want) {
		t.Fatalf("rules = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Field != want[i].Field || strings.Join(got[i].Values, ",") != strings.Join(want[i].Values, ",") {
			t.Errorf("rule %d = %+v, want %+v", i+1, got[i], want[i])
		}
	}
	// Both shapes together: the fields first, the explicit rules after.
	both := Conditions(model.Match{UserGroups: []string{"a"}, Rules: []model.Condition{{Field: "protocol", Values: []string{"tacacs"}}}})
	if len(both) != 2 || both[0].Field != "user_groups" || both[1].Field != "protocol" {
		t.Errorf("both shapes: %+v", both)
	}
	e := New([]model.Policy{{Name: "legacy", Priority: 10, Enabled: true, Allow: true, Match: m}}, Refs{})
	if res := e.Evaluate(Request{Protocol: "radius"}); res.Allowed || res.Chain[0].Reason != "用户组不匹配" {
		t.Errorf("legacy reasons changed: %+v", res.Chain)
	}
}

func TestRadiusDirectoryAndMethodScope(t *testing.T) {
	rule := model.Policy{Name: "wifi", Enabled: true, Allow: true, Match: model.Match{
		Devices: []string{"ap"}, UserGroups: []string{"wifi"},
		Rules: []model.Condition{
			{Field: "radius_source", Values: []string{"corp-ad"}},
			{Field: "radius_method", Values: []string{"pap", "eap-tls"}},
		},
	}}
	engine := New([]model.Policy{rule}, Refs{})
	for _, tc := range []struct {
		protocol, source, method string
		allowed                  bool
	}{
		{"radius", "corp-ad", "eap-tls", true},
		{"radius", "corp-ad", "pap", true},
		{"radius", "local", "pap", false},
		{"radius", "", "eap-tls", false},
		{"radius", "corp-ad", "mab", false},
		{"tacacs", "corp-ad", "pap", false},
	} {
		result := engine.Evaluate(Request{Protocol: tc.protocol, RadiusSource: tc.source, RadiusMethod: tc.method, Device: "ap", UserGroups: []string{"wifi"}})
		if result.Allowed != tc.allowed {
			t.Errorf("%+v: allowed = %v", tc, result.Allowed)
		}
	}
}
