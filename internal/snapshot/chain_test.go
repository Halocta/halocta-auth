package snapshot

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
)

// fakeSource stands in for a directory source: whom it knows, how it
// answers, and how long it takes.
type fakeSource struct {
	name  string
	users map[string]string // username → password
	down  atomic.Bool       // cannot be asked at all
	slow  time.Duration     // how long every answer takes
	calls atomic.Int32
}

func (f *fakeSource) asked(ctx context.Context) bool {
	f.calls.Add(1)
	if f.down.Load() {
		return false
	}
	if f.slow > 0 {
		select {
		case <-time.After(f.slow):
		case <-ctx.Done():
			return false
		}
	}
	return true
}

func (f *fakeSource) Check(ctx context.Context, username, password string) ([]string, identity.Outcome) {
	if !f.asked(ctx) {
		return nil, identity.Unreachable
	}
	want, ok := f.users[username]
	if !ok {
		return nil, identity.NotFound
	}
	if want != password {
		return nil, identity.Denied
	}
	return []string{"netops"}, identity.Granted
}

func (f *fakeSource) Lookup(ctx context.Context, username string) (string, []string, bool, error) {
	if !f.asked(ctx) {
		return "", nil, false, errors.New("unreachable")
	}
	if _, ok := f.users[username]; !ok {
		return "", nil, false, nil
	}
	return "cn=" + username, []string{"netops"}, true, nil
}

func (f *fakeSource) CheckCertificate(ctx context.Context, username string) ([]string, identity.Outcome) {
	_, groups, found, err := f.Lookup(ctx, username)
	switch {
	case err != nil:
		return nil, identity.Unreachable
	case !found:
		return nil, identity.NotFound
	default:
		return groups, identity.Granted
	}
}

func (f *fakeSource) Health() []identity.Health {
	return []identity.Health{{Name: f.name, State: "ok"}}
}

// chainDirectory is a directory with the given chain and budget, over a
// local store holding one user, admin / adminpw.
func chainDirectory(budget time.Duration, order ...orderedSource) *Directory {
	hash, err := identity.HashWith(identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}, "adminpw")
	if err != nil {
		panic(err)
	}
	return &Directory{
		local:  identity.NewLocal([]model.User{{Username: "admin", Hash: hash}}),
		order:  order,
		budget: budget,
	}
}

func localLink() orderedSource { return orderedSource{name: "local", local: true} }

func source(f *fakeSource) orderedSource { return orderedSource{name: f.name, src: f} }

// TestChainRules: the chain decides by how a source answers
// (docs/design-distributed.md, section 6.2). A source that has the user
// and refuses them ends the matter; one that cannot be asked, or has no
// such user, hands over to the next.
func TestChainRules(t *testing.T) {
	alice := func(name string) *fakeSource { return &fakeSource{name: name, users: map[string]string{"alice": "pw"}} }
	cases := []struct {
		name       string
		chain      []orderedSource
		user, pass string
		want       bool
		wantSource string
		wantBackup int32 // how often the source named "backup" was asked
	}{
		{"the primary knows them",
			[]orderedSource{source(alice("primary")), source(alice("backup"))}, "alice", "pw", true, "primary", 0},
		{"the primary has no such user: the next source decides",
			[]orderedSource{source(&fakeSource{name: "primary"}), source(alice("backup"))}, "alice", "pw", true, "backup", 1},
		{"…and may refuse them",
			[]orderedSource{source(&fakeSource{name: "primary"}), source(alice("backup")), localLink()}, "alice", "wrong", false, "", 1},
		{"the primary refuses them: no other source is tried",
			[]orderedSource{source(alice("primary")), source(alice("backup"))}, "alice", "wrong", false, "", 0},
		{"nobody knows them",
			[]orderedSource{source(&fakeSource{name: "primary"}), source(&fakeSource{name: "backup"})}, "alice", "pw", false, "", 1},
		{"a local user behind a directory that has no such user",
			[]orderedSource{source(&fakeSource{name: "primary"}), localLink(), source(alice("backup"))}, "admin", "adminpw", true, "local", 0},
		{"a local user with the wrong password: refused, and nothing else is tried",
			[]orderedSource{source(&fakeSource{name: "primary"}), localLink(), source(alice("backup"))}, "admin", "nope", false, "", 0},
		{"a site chain that leaves the local store out does not know local users",
			[]orderedSource{source(&fakeSource{name: "primary"})}, "admin", "adminpw", false, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := chainDirectory(0, tc.chain...)
			r, ok := d.VerifyPassword(context.Background(), tc.user, tc.pass)
			if ok != tc.want || (ok && r.Source != tc.wantSource) {
				t.Fatalf("VerifyPassword = %+v %v, want source %q ok %v", r, ok, tc.wantSource, tc.want)
			}
			for _, s := range tc.chain {
				if f, is := s.src.(*fakeSource); is && f.name == "backup" && f.calls.Load() != tc.wantBackup {
					t.Errorf("the backup was asked %d times, want %d", f.calls.Load(), tc.wantBackup)
				}
			}
		})
	}
}

// TestChainUnreachable: a source that cannot be asked is no decision. The
// next one decides, and if there is none the login is refused.
func TestChainUnreachable(t *testing.T) {
	down := func(name string) *fakeSource {
		f := &fakeSource{name: name, users: map[string]string{"alice": "pw"}}
		f.down.Store(true)
		return f
	}
	if r, ok := chainDirectory(0, source(down("primary")), source(&fakeSource{name: "backup", users: map[string]string{"alice": "pw"}})).
		VerifyPassword(context.Background(), "alice", "pw"); !ok || r.Source != "backup" {
		t.Errorf("a primary that cannot be asked = %+v %v, want the backup to grant", r, ok)
	}
	if _, ok := chainDirectory(0, source(down("primary")), source(down("backup"))).
		VerifyPassword(context.Background(), "alice", "pw"); ok {
		t.Error("nobody could be asked, and the login was granted")
	}
}

// TestChainBudget: a site's chain answers within its budget. A primary
// that does not answer in time is not waited past it, and the next source
// still gets its turn. Without a budget — a node that is not a site with
// a chain — a slow source is waited for as before.
func TestChainBudget(t *testing.T) {
	hanging := func(name string) *fakeSource {
		return &fakeSource{name: name, users: map[string]string{"alice": "pw"}, slow: 10 * time.Second}
	}

	d := chainDirectory(300*time.Millisecond, source(hanging("primary")), source(&fakeSource{name: "backup", users: map[string]string{"alice": "pw"}}))
	began := time.Now()
	if r, ok := d.VerifyPassword(context.Background(), "alice", "pw"); !ok || r.Source != "backup" {
		t.Fatalf("with a hanging primary = %+v %v, want the backup to grant", r, ok)
	} else if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the chain took %v with a 300 ms budget", took)
	}

	d = chainDirectory(300*time.Millisecond, source(hanging("primary")), source(hanging("backup")))
	began = time.Now()
	if _, ok := d.VerifyPassword(context.Background(), "alice", "pw"); ok {
		t.Fatal("nothing answered in time, and the login was granted")
	} else if took := time.Since(began); took > 2*time.Second {
		t.Errorf("the chain took %v with a 300 ms budget", took)
	}

	d = chainDirectory(0, source(&fakeSource{name: "primary", users: map[string]string{"alice": "pw"}, slow: 150 * time.Millisecond}), localLink())
	began = time.Now()
	if r, ok := d.VerifyPassword(context.Background(), "alice", "pw"); !ok || r.Source != "primary" {
		t.Fatalf("without a budget = %+v %v, want the primary to grant", r, ok)
	} else if took := time.Since(began); took < 150*time.Millisecond {
		t.Errorf("the slow primary was not waited for: %v", took)
	}
}

func sameNames(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestSiteChainWiring: a site with a chain of its own asks exactly the
// sources it names, within a budget, and is told of names that are no
// source; a node that is not such a site keeps the sequence every node
// uses.
func TestSiteChainWiring(t *testing.T) {
	sources := []model.IdentitySource{
		{Name: "ad-a", Type: "ad", URL: "ldap://a:389"},
		{Name: "ad-b", Type: "ad", URL: "ldap://b:389"},
		{Name: "ad-c", Type: "ad", URL: "ldap://c:389"},
	}
	names := func(d *Directory) (out []string) {
		for _, s := range d.order {
			out = append(out, s.name)
		}
		return out
	}

	plain := NewDirectory(model.Config{IdentitySources: sources,
		IdentitySequences: []model.IdentitySequence{{Name: "default", Sources: []string{"ad-c", "local"}}}, IdentityDefault: "default"})
	if got := names(plain); !sameNames(got, []string{"ad-c", "local", "ad-a", "ad-b"}) || plain.budget != 0 {
		t.Errorf("not a site: chain = %v budget = %v, want the sequence's order, then the rest, and no budget", got, plain.budget)
	}

	site := NewDirectory(model.Config{IdentitySources: sources, Site: &model.SiteSettings{
		Identity: &model.SiteIdentity{Chain: []string{"ad-b", "local", "ad-nope", "ad-b"}},
	}})
	if got := names(site); !sameNames(got, []string{"ad-b", "local"}) {
		t.Errorf("a site's chain = %v, want exactly ad-b then local (no repeats, nothing else)", got)
	}
	if site.budget != defaultBudget || len(site.Warnings) != 1 {
		t.Errorf("budget = %v warnings = %v, want %v and one warning about ad-nope", site.budget, site.Warnings, defaultBudget)
	}
	if len(site.ldaps) != 1 || site.ldaps[0].Name() != "ad-b" {
		t.Errorf("LDAP sources of the site's chain = %d, want just ad-b", len(site.ldaps))
	}
	if h := site.Health(); len(h) != 1 || h[0].Name != "ad-b" || h[0].State != "unknown" {
		t.Errorf("health = %+v, want ad-b not asked yet", h)
	}

	site = NewDirectory(model.Config{IdentitySources: sources, Site: &model.SiteSettings{
		Identity: &model.SiteIdentity{Chain: []string{"ad-a"}, BudgetMS: 1500},
	}})
	if site.budget != 1500*time.Millisecond {
		t.Errorf("budget = %v, want 1.5s", site.budget)
	}
	// A chain naming nothing usable falls back to the one every node uses.
	site = NewDirectory(model.Config{IdentitySources: sources, Site: &model.SiteSettings{
		Identity: &model.SiteIdentity{Chain: []string{"ad-nope"}},
	}})
	if got := names(site); !sameNames(got, []string{"local", "ad-a", "ad-b", "ad-c"}) {
		t.Errorf("a chain with no usable source = %v, want the default chain", got)
	}
}

// TestChainVerdicts: a login that was not granted says why. One where no
// source could be asked is not the user's failure: it must not count
// towards a lockout, or the users of a dead directory lock themselves out
// by trying, and stay locked after it comes back.
func TestChainVerdicts(t *testing.T) {
	down := func(name string) *fakeSource {
		f := &fakeSource{name: name, users: map[string]string{"alice": "pw"}}
		f.down.Store(true)
		return f
	}
	cases := []struct {
		name       string
		chain      []orderedSource
		user, pass string
		want       Verdict
	}{
		{"granted by the primary", []orderedSource{source(&fakeSource{name: "primary", users: map[string]string{"alice": "pw"}})}, "alice", "pw", VerdictGranted},
		{"granted by the next after an unreachable one", []orderedSource{source(down("primary")), source(&fakeSource{name: "backup", users: map[string]string{"alice": "pw"}})}, "alice", "pw", VerdictGranted},
		{"refused by a source that has the user", []orderedSource{source(&fakeSource{name: "primary", users: map[string]string{"alice": "pw"}})}, "alice", "wrong", VerdictRefused},
		{"nobody knows the user", []orderedSource{source(&fakeSource{name: "primary"}), localLink()}, "nobody", "x", VerdictRefused},
		{"nobody can be asked", []orderedSource{source(down("primary")), source(down("backup"))}, "alice", "pw", VerdictUnverifiable},
		{"a source that might have known the user could not be asked", []orderedSource{source(down("primary")), localLink()}, "alice", "pw", VerdictUnverifiable},
		{"…but one that answered refused them", []orderedSource{source(down("primary")), localLink()}, "admin", "wrong", VerdictRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, verdict := chainDirectory(0, tc.chain...).Check(context.Background(), tc.user, tc.pass)
			if verdict != tc.want {
				t.Errorf("verdict = %v, want %v", verdict, tc.want)
			}
		})
	}
}
