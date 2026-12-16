//go:build directoryfixture

package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"halocta/internal/adminapi"
	"halocta/internal/identity"
	"halocta/internal/store"
)

// Only deploy/acceptance/employee-directory.sh supplies these isolated fixtures.
// Never use the optional live test's environment to select a password target.
func TestOfflineEmployeeDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	d, err := openADDirectory(ctx, store.JSONFile{Path: "/fixture/directory.json"}, "/fixture/ad-directory.dsn")
	if err != nil {
		t.Fatal(err)
	}
	defer d.pool.Close()

	var limited bool
	err = d.pool.QueryRow(ctx, `SELECT current_user='fixture_reader'
		AND has_table_privilege('public.employee_portal_ad_directory','SELECT')
		AND NOT has_table_privilege('public.identity_sources','SELECT')`).Scan(&limited)
	if err != nil || !limited {
		t.Fatalf("expected the portal view reader, got limited=%t, error=%v", limited, err)
	}
	cfg, _, err := d.LoadConfig(ctx)
	if err != nil || len(cfg.IdentitySources) != 1 {
		t.Fatalf("expected one source, error=%v", err)
	}
	src := cfg.IdentitySources[0]
	if src.Name != "fixture" || src.Type != "ad" || src.URL != "ldaps://127.0.0.1:1636" ||
		len(src.Servers) != 0 || src.CACert == "" || src.BindDN == "" || src.BindPassword == "" {
		t.Fatal("expected an isolated LDAPS fixture with service bind and a private CA")
	}
	raw, err := os.ReadFile("/fixture/employee-password")
	if err != nil || len(raw) == 0 {
		t.Fatal("missing synthetic employee password")
	}
	password := string(raw)
	t.Run("UPN and employee bind", func(t *testing.T) {
		a, _, groups, err := adminapi.DirectoryAccountGroups(ctx, d, src.Name, "alice@example.test", &password)
		if err != nil {
			t.Fatal(err)
		}
		if a.Source != src.Name || a.Username != "alice" || a.Principal != "S-1-5-21-100-200-300-1001" ||
			a.DirectoryEmail != "alice@example.test" || !slices.Equal(groups.Mapped, []string{"employees"}) ||
			!slices.Equal(groups.DirectAD, []string{"cn=staff,dc=example,dc=test"}) {
			t.Fatal("wrong canonical identity, email or group mapping")
		}
	})
	t.Run("employee bind rejected", func(t *testing.T) {
		invalid := password + "-invalid"
		if _, _, err := adminapi.IdentifyDirectoryAccount(ctx, d, src.Name, "alice", &invalid); !errors.Is(err, store.ErrMFAState) {
			t.Fatalf("expected invalid credentials to be denied, got %v", err)
		}
	})
	for _, tc := range []struct {
		name string
		want identity.Outcome
	}{
		{"blocked", identity.Granted},
		{"expired", identity.Granted},
		{"inactive", identity.Denied},
		{"missing", identity.NotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Prove the two local restrictions do not pass just because the fixture lacks these users.
			if _, _, got := identity.NewLDAP(src).RoutedAccount(ctx, tc.name, nil); got != tc.want {
				t.Fatalf("directory outcome=%v, want %v", got, tc.want)
			}
			if _, _, err := adminapi.IdentifyDirectoryAccount(ctx, d, src.Name, tc.name, nil); !errors.Is(err, store.ErrMFAState) {
				t.Fatalf("expected portal refusal, got %v", err)
			}
		})
	}
	t.Run("untrusted CA", func(t *testing.T) {
		untrusted := src
		untrusted.CACert = ""
		if _, _, got := identity.NewLDAP(untrusted).RoutedAccount(ctx, "alice", nil); got != identity.Unreachable {
			t.Fatalf("expected untrusted LDAPS endpoint to be unavailable, got %v", got)
		}
	})
}
