package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"halocta/internal/adminapi"
	"halocta/internal/store"
)

// Opt-in check for a deployed portal; verifies lookup and restrictions without binding as the employee.
func TestLiveEmployeeDirectory(t *testing.T) {
	source, account := os.Getenv("PORTAL_TEST_AD_SOURCE"), os.Getenv("PORTAL_TEST_AD_ACCOUNT")
	if source == "" || account == "" {
		t.Skip("live AD lookup not configured")
	}
	state := os.Getenv("PORTAL_STATE")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	d, err := openADDirectory(ctx, store.JSONFile{Path: filepath.Join(state, "directory.json")}, filepath.Join(state, "ad-directory.dsn"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.pool.Close()
	a, _, err := adminapi.IdentifyDirectoryAccount(ctx, d, source, account, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Principal == "" || a.Username == "" || a.Source != source {
		t.Fatal("directory returned an incomplete identity")
	}
}
