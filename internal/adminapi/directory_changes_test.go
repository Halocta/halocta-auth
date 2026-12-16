package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type directoryEditStore struct{ *memStore }

func (m *directoryEditStore) SetDirectoryEmail(_ context.Context, source, principal, email string, manual bool) error {
	if source != "corp" || principal != "S-1-5-21-100" {
		return store.ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.version++
	return nil
}

func (m *directoryEditStore) UpdateLocalProfile(ctx context.Context, u model.User, password, ntHash, mfa, expiry bool) error {
	return m.UpsertUser(ctx, u)
}

func TestDirectoryEmailNotifiesNodes(t *testing.T) {
	db := &directoryEditStore{newMemStore(t)}
	api := NewServer(db, time.Hour, nil)
	n := &memNotifier{}
	api.Notifier = n
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	token := login(t, ts, "admin", "password1")
	const email = "private@example.test"
	edit := func(principal, address string, want int) {
		t.Helper()
		body := `{"source":"corp","principal":"` + principal + `","mode":"manual","email":"` + address + `"}`
		if code, _ := call(t, ts, http.MethodPost, "/v1/directory-users/email", token, body); code != want {
			t.Fatalf("email update: got %d, want %d", code, want)
		}
	}
	edit("missing", email, 404)
	edit("S-1-5-21-100", "invalid", 400)
	edit("S-1-5-21-100", email, 200)
	edit("S-1-5-21-100", "", 200)
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Equal(n.versions, []int64{2, 3}) {
		t.Errorf("expected one notification per successful change, got %v", n.versions)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	count := 0
	for _, event := range db.audits {
		if event.Action == "directory-user.email" {
			count++
			detail, err := json.Marshal(event.Detail)
			if err != nil || strings.Contains(string(detail), email) || event.Detail["mode"] != "manual" {
				t.Error("unexpected email audit fields")
			}
		}
	}
	if count != 2 {
		t.Fatalf("expected two audit records, got %d", count)
	}
}

func TestLocalUserExpiryAudit(t *testing.T) {
	db := &directoryEditStore{newMemStore(t)}
	api := NewServer(db, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	token := login(t, ts, "admin", "password1")
	expiry := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	code, _ := call(t, ts, http.MethodPost, "/v1/users", token, `{"username":"trainee","password":"temporary-secret","expires_at":"`+expiry+`"}`)
	if code != 201 {
		t.Fatalf("create: %d", code)
	}
	for _, body := range []string{`{"full_name":"attendee"}`, `{"expires_at":null}`} {
		if code, _ := call(t, ts, http.MethodPut, "/v1/users/trainee", token, body); code != 200 {
			t.Fatalf("update: %d", code)
		}
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	var changes []string
	for _, event := range db.audits {
		if event.Action != "user.create" && event.Action != "user.update" {
			continue
		}
		raw, err := json.Marshal(event.Detail)
		if err != nil || strings.Contains(string(raw), "temporary-secret") {
			t.Fatal("unexpected local user audit fields")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		changes = append(changes, string(fields["expires_at"]))
	}
	if !slices.Equal(changes, []string{`"` + expiry + `"`, "", "null"}) {
		t.Fatalf("audit should distinguish setting, preserving and clearing expiry: %q", changes)
	}
}
