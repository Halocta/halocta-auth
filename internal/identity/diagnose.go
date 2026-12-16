package identity

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"halocta/internal/model"
)

// Step is one probe of a directory diagnosis.
type Step struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	MS     int64  `json:"ms"`
}

// Diagnose probes a source configuration step by step without touching
// the stored one — the "test connection" button runs it on unsaved form
// values, the per-source test on the saved entry. user/password, when
// given, add a credential check; they are used for the bind only.
func Diagnose(ctx context.Context, src model.IdentitySource, user, password string) []Step {
	l := NewLDAP(src)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var steps []Step
	timed := func(name string, fn func() (bool, string)) bool {
		start := time.Now()
		done := make(chan Step, 1)
		go func() {
			ok, detail := fn()
			done <- Step{Name: name, OK: ok, Detail: detail}
		}()
		step := Step{Name: name}
		select {
		case step = <-done:
		case <-time.After(8 * time.Second):
			step.Detail = "timed out after 8s"
		case <-ctx.Done():
			step.Detail = "cancelled"
		}
		step.MS = time.Since(start).Milliseconds()
		steps = append(steps, step)
		return step.OK
	}

	// 1. Transport: TCP + optional StartTLS.
	var conn *directoryConn
	if !timed("connect", func() (bool, string) {
		c, err := l.dialAny(ctx)
		if err != nil {
			return false, err.Error()
		}
		conn = c
		context.AfterFunc(ctx, func() { c.Close() })
		tls := "plain"
		if strings.HasPrefix(strings.ToLower(c.endpoint), "ldaps:") {
			tls = "LDAPS"
		} else if src.StartTLS {
			tls = "StartTLS"
		}
		detail := "connected to " + c.endpoint + " (" + tls + ")"
		if c.priorFailures != nil {
			detail += "\nEarlier directory attempts: " + c.priorFailures.Error()
		}
		return true, detail
	}) {
		return steps
	}

	// 2. Service bind (anonymous when no bind DN is configured).
	if !timed("service bind", func() (bool, string) {
		if src.BindDN == "" {
			// A new LDAP connection already has an anonymous identity.
			return true, "anonymous directory access"
		}
		if err := conn.bind(src.BindDN, src.BindPassword); err != nil {
			return false, err.Error()
		}
		return true, "bound as " + src.BindDN
	}) {
		return steps
	}

	// 3. Directory search: the base must be readable with the login filter.
	if !timed("directory search", func() (bool, string) {
		if src.BaseDN == "" && !l.forestSearch() {
			return false, "base DN is empty"
		}
		who := user
		if who == "" {
			who = "*"
		}
		filter := l.loginFilter(who)
		if who == "*" {
			filter = strings.ReplaceAll(filter, "\\2a", "*")
		}
		req := ldap.NewSearchRequest(
			src.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 8, false,
			filter, []string{"1.1"}, l.searchControls())
		res, err := conn.Search(req)
		return searchProbeResult(src.BaseDN, user, res, err)
	}) {
		return steps
	}

	// 4. Credential check — only with both values.
	if user != "" && password != "" {
		timed("user credentials", func() (bool, string) {
			groups, ok, err := l.Verify(ctx, user, password)
			if err != nil {
				return false, err.Error()
			}
			if !ok {
				if reason, _ := l.lastBindReason.Load().(string); reason != "" {
					return false, reason
				}
				return false, "invalid credentials"
			}
			return true, "authenticated, " + strconv.Itoa(len(groups)) + " mapped group(s)"
		})
	}
	return steps
}

func searchProbeResult(baseDN, user string, res *ldap.SearchResult, err error) (bool, string) {
	// AD can return one entry followed by sizeLimitExceeded when
	// further entries match. That entry proves a discovery search.
	if err != nil && !(user == "" && res != nil && len(res.Entries) > 0 &&
		ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)) {
		return false, err.Error()
	}
	if res == nil || len(res.Entries) == 0 {
		return false, "no entry matched under " + baseDN
	}
	if user != "" {
		return true, "found " + res.Entries[0].DN
	}
	return true, "base readable (" + strconv.Itoa(len(res.Entries)) + " entry)"
}
