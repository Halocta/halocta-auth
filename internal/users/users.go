// Package users provides the M0 stub identity table, loaded from the
// environment as "user:pass,user:pass". The real identity providers
// (PostgreSQL local store, LDAP) land in M1 and replace this table behind
// the same Check call, so the daemons do not change.
package users

import (
	"fmt"
	"halocta/internal/identity"
	"halocta/internal/model"
	"strings"
)

// Table maps usernames to passwords. M0 stores cleartext only because the
// table lives in an environment variable for development; M1 moves it to
// argon2id hashes in PostgreSQL (docs/design.md section 4.2).
type Table map[string]string

// Load parses a comma-separated "user:pass" list. Entries may be empty.
func Load(env string) (Table, error) {
	t := Table{}
	for _, pair := range strings.Split(strings.TrimSpace(env), ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		user, pass, ok := strings.Cut(pair, ":")
		if !ok || user == "" || pass == "" {
			return nil, fmt.Errorf("users: invalid entry, expected a nonempty username and password")
		}
		t[user] = pass
	}
	return t, nil
}

// Check reports whether the credential matches. Unknown users and wrong
// passwords are indistinguishable to callers, mirroring how the pipeline
// must answer devices (no username oracle).
func (t Table) Check(username, password string) bool {
	pass, ok := t[username]
	return ok && password == pass
}

// StubConfig builds a demo model.Config from a "user:pass,..." list:
// permissive shell access at privilege 15 with dangerous commands denied.
// It exists so both daemons can run without a database for lab tests.
func StubConfig(env string) (model.Config, error) {
	tbl, err := Load(env)
	if err != nil {
		return model.Config{}, err
	}
	priv15 := 15
	cfg := model.Config{
		Policies: []model.Policy{{
			Name: "stub-default", Priority: 100, Enabled: true, Allow: true,
			Outputs: model.Outputs{
				PrivLvl: &priv15,
				CmdDeny: []string{"conf.*", "delete.*", "erase.*", "format.*", "install.*", "reload.*", "write.*"},
			},
		}},
	}
	for u := range tbl {
		h, err := identity.Hash(tbl[u])
		if err != nil {
			return model.Config{}, err
		}
		cfg.Users = append(cfg.Users, model.User{Username: u, Hash: h})
	}
	return cfg, nil
}
