package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"halocta/internal/model"
)

// Conditions returns rules in the order used for evaluation and node snapshots.
func Conditions(m model.Match) []model.Condition { return m.Conditions() }

// compileRule builds the test for one rule: "" when the request satisfies
// it, otherwise which condition failed. It returns the reason the policy
// must be skipped, if any ("" when the rule is usable); num is the rule's
// 1-based number, for those reasons.
func compileRule(r model.Condition, refs Refs, policy string, num int) (func(Request) string, string) {
	bad := func(format string, args ...any) (func(Request) string, string) {
		return nil, fmt.Sprintf("%s: rule %d: %s", policy, num, fmt.Sprintf(format, args...))
	}
	if len(r.Values) == 0 && r.Field != "time" && r.Field != "ad_groups" {
		return bad("no value")
	}
	switch r.Field {
	case "ad_groups":
		if len(r.ADGroups) == 0 {
			return bad("no AD group selected")
		}
		for _, ref := range r.ADGroups {
			if !validADGroup(ref) {
				return bad("invalid AD group reference")
			}
		}
		return func(req Request) string {
			for _, ref := range r.ADGroups {
				for _, membership := range req.ADGroups {
					if ref.Source == membership.Source && ref.DN == membership.DN {
						return ""
					}
				}
			}
			return "AD 组不匹配"
		}, ""
	case "usernames":
		return func(req Request) string {
			for _, v := range r.Values {
				if v == req.Username {
					return ""
				}
			}
			return "用户不匹配"
		}, ""
	case "user_groups":
		return func(req Request) string {
			for _, g := range req.UserGroups {
				for _, v := range r.Values {
					if v == g {
						return ""
					}
				}
			}
			return "用户组不匹配"
		}, ""
	case "endpoint_groups":
		for _, name := range r.Values {
			if !model.ValidEndpointGroupName(name) {
				return bad("invalid endpoint group")
			}
		}
		return func(req Request) string {
			for _, name := range req.EndpointGroups {
				if slices.Contains(r.Values, name) {
					return ""
				}
			}
			return "终端组不匹配"
		}, ""
	case "devices":
		return func(req Request) string {
			for _, v := range r.Values {
				// A device is one device however many addresses it has; a
				// policy that names the one the request came to still holds.
				if v == req.Device || req.DeviceEntry != "" && v == req.DeviceEntry {
					return ""
				}
			}
			return "设备不匹配"
		}, ""
	case "device_groups":
		return func(req Request) string {
			for _, g := range req.DeviceGroups {
				for _, v := range r.Values {
					if v == g {
						return ""
					}
				}
			}
			return "设备组不匹配"
		}, ""
	case "device_ips":
		return func(req Request) string {
			for _, v := range r.Values {
				if matchDeviceIPs([]string{v}, req.DeviceIP) {
					return ""
				}
			}
			return "设备 IP 不匹配"
		}, ""
	case "access_point", "access_site":
		for _, v := range r.Values {
			if strings.TrimSpace(v) == "" {
				return bad("empty AP or access site")
			}
		}
		return func(req Request) string {
			value := req.AccessPoint
			if r.Field == "access_site" {
				value = req.AccessSite
			}
			if req.Protocol == "radius" && value != "" && slices.Contains(r.Values, value) {
				return ""
			}
			if r.Field == "access_site" {
				return "接入站点不匹配"
			}
			return "接入 AP 不匹配"
		}, ""
	case "ssid":
		for _, name := range r.Values {
			if !model.ValidSSID(name) {
				return bad("SSID must contain 1–32 bytes of text")
			}
		}
		return func(req Request) string {
			if req.Protocol == "radius" && req.SSID != "" && slices.Contains(r.Values, req.SSID) {
				return ""
			}
			return "SSID 不匹配"
		}, ""
	case "radius_source":
		return func(req Request) string {
			if req.Protocol == "radius" && req.RadiusSource != "" && slices.Contains(r.Values, req.RadiusSource) {
				return ""
			}
			return "RADIUS 身份源不匹配"
		}, ""
	case "access_type":
		for _, v := range r.Values {
			if !model.ValidAccessFilter(v) || v == "unknown" || v == "test" {
				return bad("unsupported RADIUS access type %q", v)
			}
		}
		return func(req Request) string {
			if req.Protocol == "radius" && slices.ContainsFunc(r.Values, func(v string) bool {
				return model.MatchAccessType(req.AccessType, v)
			}) {
				return ""
			}
			return "接入类型不匹配"
		}, ""
	case "nas_port_type":
		normalize := func(v string) string {
			switch strings.ToLower(v) {
			case "19", "wireless-802.11":
				return "wireless-802.11"
			case "5", "virtual":
				return "virtual"
			case "15", "ethernet":
				return "ethernet"
			default:
				return ""
			}
		}
		for _, v := range r.Values {
			if normalize(v) == "" {
				return bad("unsupported NAS-Port-Type %q", v)
			}
		}
		return func(req Request) string {
			if req.Protocol == "radius" && req.NASPortType != "" && slices.ContainsFunc(r.Values, func(v string) bool { return normalize(v) == normalize(req.NASPortType) }) {
				return ""
			}
			return "NAS-Port-Type 不匹配"
		}, ""
	case "radius_method":
		return func(req Request) string {
			// Existing MS-CHAPv2 rules include its PEAP use as well as native MS-CHAPv2.
			matches := slices.Contains(r.Values, req.RadiusMethod) || (req.RadiusMethod == "ad-machine-tls" && slices.Contains(r.Values, "eap-tls")) || (req.RadiusMethod == "peap-mschapv2" && slices.Contains(r.Values, "mschapv2"))
			if req.Protocol == "radius" && req.RadiusMethod != "" && matches {
				return ""
			}
			return "RADIUS 认证方式不匹配"
		}, ""
	case "protocol":
		return func(req Request) string {
			for _, v := range r.Values {
				if strings.EqualFold(v, req.Protocol) {
					return ""
				}
			}
			return "协议不匹配"
		}, ""
	case "time_range":
		tr, ok := refs.TimeRanges[r.Values[0]]
		if !ok {
			return bad("unknown time_range %q", r.Values[0])
		}
		w, err := parseWindow(model.TimeWindow{Weekdays: tr.Weekdays, Start: tr.Start, End: tr.End, TZ: tr.TZ})
		if err != nil {
			return nil, fmt.Sprintf("%s: time_range %s: %v", policy, tr.Name, err)
		}
		return timeHolds(w), ""
	case "time":
		if r.Time == nil {
			return bad("no time window")
		}
		w, err := parseWindow(*r.Time)
		if err != nil {
			return nil, fmt.Sprintf("%s: time: %v", policy, err)
		}
		return timeHolds(w), ""
	}
	return bad("unknown field %q", r.Field)
}

func timeHolds(w *window) func(Request) string {
	return func(req Request) string {
		if w.contains(req.Time, req.UserLoc) {
			return ""
		}
		if w.userZone && req.UserLoc == nil {
			return "用户未设置时区"
		}
		return "不在生效时段"
	}
}

// node is a parsed rule-logic expression: a rule number, or two nodes
// joined by and / or.
type node struct {
	rule        int  // 1-based; 0 for a join
	and         bool // joined by "and"; false is "or"
	left, right *node
}

// ParseLogic parses a rule-logic expression over the rules 1..n, the way
// EMS writes it: "1 and (2 or 3)". and / or (also &&, ||, 且, 或) join rule
// numbers; and binds tighter than or; parentheses group. Empty means every
// rule, returned as nil.
func ParseLogic(expr string, n int) (*node, error) {
	tokens, err := tokenizeLogic(expr, n)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, nil
	}
	p := &logicParser{tokens: tokens}
	root, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, fmt.Errorf("unexpected %s", p.tokens[p.pos].describe())
	}
	return root, nil
}

type token struct {
	kind byte // 'n' rule number, 'a' and, 'o' or, '(' ')'
	rule int
}

func (t token) describe() string {
	switch t.kind {
	case 'n':
		return "rule " + strconv.Itoa(t.rule)
	case 'a':
		return "and"
	case 'o':
		return "or"
	}
	return string(t.kind)
}

func tokenizeLogic(expr string, n int) ([]token, error) {
	var out []token
	src := []rune(expr)
	isWord := func(c rune) bool {
		return unicode.IsLetter(c) || c == '&' || c == '|' || c == '且' || c == '或'
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case unicode.IsDigit(c):
			j := i
			for j < len(src) && unicode.IsDigit(src[j]) {
				j++
			}
			k, _ := strconv.Atoi(string(src[i:j]))
			if k < 1 || k > n {
				return nil, fmt.Errorf("rule %d does not exist (there are %d)", k, n)
			}
			out = append(out, token{kind: 'n', rule: k})
			i = j
		case c == '(' || c == ')' || c == '（' || c == '）':
			// A Chinese IME writes full-width parentheses; they group the
			// same way.
			if c == '（' {
				c = '('
			} else if c == '）' {
				c = ')'
			}
			out = append(out, token{kind: byte(c)})
			i++
		case isWord(c):
			j := i
			for j < len(src) && isWord(src[j]) {
				j++
			}
			switch strings.ToLower(string(src[i:j])) {
			case "and", "&&", "且":
				out = append(out, token{kind: 'a'})
			case "or", "||", "或":
				out = append(out, token{kind: 'o'})
			default:
				return nil, fmt.Errorf("expected and or or, found %q", string(src[i:j]))
			}
			i = j
		default:
			return nil, fmt.Errorf("unexpected %q", string(c))
		}
	}
	return out, nil
}

// logicParser reads tokens by the grammar
//
//	or     := and { "or" and }
//	and    := factor { "and" factor }
//	factor := rule | "(" or ")"
type logicParser struct {
	tokens []token
	pos    int
}

func (p *logicParser) or() (*node, error) {
	left, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.pos < len(p.tokens) && p.tokens[p.pos].kind == 'o' {
		p.pos++
		right, err := p.and()
		if err != nil {
			return nil, err
		}
		left = &node{left: left, right: right}
	}
	return left, nil
}

func (p *logicParser) and() (*node, error) {
	left, err := p.factor()
	if err != nil {
		return nil, err
	}
	for p.pos < len(p.tokens) && p.tokens[p.pos].kind == 'a' {
		p.pos++
		right, err := p.factor()
		if err != nil {
			return nil, err
		}
		left = &node{and: true, left: left, right: right}
	}
	return left, nil
}

func (p *logicParser) factor() (*node, error) {
	if p.pos >= len(p.tokens) {
		return nil, fmt.Errorf("the expression ends early")
	}
	t := p.tokens[p.pos]
	switch t.kind {
	case 'n':
		p.pos++
		return &node{rule: t.rule}, nil
	case '(':
		p.pos++
		inner, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.pos >= len(p.tokens) || p.tokens[p.pos].kind != ')' {
			return nil, fmt.Errorf("an opening %q is not closed", "(")
		}
		p.pos++
		return inner, nil
	}
	return nil, fmt.Errorf("expected a rule number, found %s", t.describe())
}

// eval reports whether the expression holds; holds[i] says whether rule
// i+1 does.
func (n *node) eval(holds []bool) bool {
	if n.rule > 0 {
		return holds[n.rule-1]
	}
	if n.and {
		return n.left.eval(holds) && n.right.eval(holds)
	}
	return n.left.eval(holds) || n.right.eval(holds)
}

// rules records the rule numbers the expression names.
func (n *node) rules(out map[int]bool) {
	if n.rule > 0 {
		out[n.rule] = true
		return
	}
	n.left.rules(out)
	n.right.rules(out)
}

// String writes the expression back in its canonical form. A part joined
// by the other operator gets parentheses — "(1 and 2) or 3" reads at a
// glance where "1 and 2 or 3" does not — while a run of the same operator
// is written flat.
func (n *node) String() string {
	if n.rule > 0 {
		return strconv.Itoa(n.rule)
	}
	side := func(child *node) string {
		s := child.String()
		if child.rule == 0 && child.and != n.and {
			return "(" + s + ")"
		}
		return s
	}
	if n.and {
		return side(n.left) + " and " + side(n.right)
	}
	return side(n.left) + " or " + side(n.right)
}
