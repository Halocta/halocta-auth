package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// The management installer runs this command under the service UID on a
// persistent private volume. The serving process never receives the DBA DSN.
func bootstrapManagement(ctx context.Context, dir, adminDSN string) error {
	if dir == "" || adminDSN == "" {
		return errors.New("configure the management SSO state directory and bootstrap database connection")
	}
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return errors.New("cannot connect to management database")
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(1397968690,0)"); err != nil {
		return err
	}
	var role, trusted string
	var enabled, existingApplications bool
	err = tx.QueryRow(ctx, `SELECT coalesce(r.db_role::text,''),coalesce(r.enabled,false),coalesce(t.fingerprint,''),
 EXISTS(SELECT FROM sso_applications) OR EXISTS(SELECT FROM sso_provider_settings) OR EXISTS(SELECT FROM sso_adfs)
 FROM (VALUES(1)) x(i) LEFT JOIN sso_node_roles r ON r.target='management' LEFT JOIN sso_cluster_trust t ON t.singleton`).Scan(&role, &enabled, &trusted, &existingApplications)
	if err != nil {
		return err
	}
	if !enabled {
		return tx.Commit(ctx)
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	keyPath := filepath.Join(dir, "sso-signing.key")
	for _, filename := range []string{keyPath, filepath.Join(dir, "sso-saml.pem")} {
		if _, err = os.Stat(filename); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if trusted != "" || existingApplications {
				return errors.New("restore the existing issuer signing files to the management SSO volume")
			}
			if filename == keyPath {
				if err = initialSigningKey(dir); err != nil {
					return err
				}
			}
		}
	}
	op, err := loadSigningProvider(dir, "", nil, nil)
	if err != nil {
		return err
	}
	fingerprint := signingFingerprint(op)
	if trusted != "" && trusted != fingerprint {
		return errors.New("management signing keys do not match the registered issuer")
	}
	// Persist the credential before committing CREATE ROLE. A retry after a
	// crash must use the same name and password, including on first install.
	credential := filepath.Join(dir, "management.dsn")
	raw, err := os.ReadFile(credential)
	if errors.Is(err, os.ErrNotExist) {
		if role == "" {
			role = "halocta_sso_" + randomHex(12)
		}
		if !bootstrapRole.MatchString(role) {
			return errors.New("unexpected management login name")
		}
		var exists bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1)", role).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("restore management.dsn for the existing database login")
		}
		raw = []byte(fmt.Sprintf("user=%s password=%s\n", role, randomHex(32)))
		if err = saveCredential(dir, credential, raw); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	fields := bootstrapCredential.FindStringSubmatch(strings.TrimSpace(string(raw)))
	if fields == nil || (role != "" && role != fields[1]) {
		return errors.New("management.dsn does not match the assigned database login")
	}
	role = fields[1]
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1)", role).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		// Both interpolated values have already matched strict lower-case hex patterns.
		if _, err = tx.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '%s' IN ROLE halocta_sso_runtime", pgx.Identifier{role}.Sanitize(), fields[2])); err != nil {
			return errors.New("cannot provision management SSO database login")
		}
	} else {
		var assigned bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM sso_node_roles WHERE target='management' AND db_role=$1)", role).Scan(&assigned); err != nil {
			return err
		}
		if !assigned {
			return errors.New("database login already belongs to another installation")
		}
	}
	if _, err = tx.Exec(ctx, "INSERT INTO sso_node_roles(target,db_role,enabled) SELECT 'management',$1,false WHERE NOT EXISTS (SELECT FROM sso_node_roles WHERE target='management') ON CONFLICT(target) DO NOTHING", role); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO sso_cluster_trust(fingerprint) VALUES($1) ON CONFLICT DO NOTHING", fingerprint); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

var bootstrapRole = regexp.MustCompile("^halocta_sso_[0-9a-f]{24}$")
var bootstrapCredential = regexp.MustCompile("^user=(halocta_sso_[0-9a-f]{24}) password=([0-9a-f]{64})$")

func randomHex(n int) string { v := make([]byte, n); rand.Read(v); return hex.EncodeToString(v) }
func saveCredential(dir, path string, data []byte) error {
	f, err := os.CreateTemp(dir, ".management-dsn-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
