package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type sessionLookupCounter struct {
	*memStore
	reads atomic.Int32
}

func (db *sessionLookupCounter) LookupSession(ctx context.Context, hash []byte) (Session, error) {
	db.reads.Add(1)
	return db.memStore.LookupSession(ctx, hash)
}

func TestMeReportsSessionTimeWithoutRenewal(t *testing.T) {
	db := &sessionLookupCounter{memStore: newMemStore(t)}
	ts := httptest.NewServer(ResponseHeaders(NewServer(db, time.Hour, nil).Handler()))
	defer ts.Close()
	token := login(t, ts, "admin", "password1")
	key := string(sha256Sum(t, token))
	setExpiry := func(expiry time.Time) {
		db.mu.Lock()
		defer db.mu.Unlock()
		s := db.sessions[key]
		s.ExpiresAt = expiry
		db.sessions[key] = s
	}
	// The stored session need not have been created with the current server TTL.
	deadline := time.Now().Add(3 * time.Minute).In(time.FixedZone("UTC+8", 8*3600))
	setExpiry(deadline)
	for _, browser := range []bool{true, false} {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/me", nil)
		if err != nil {
			t.Fatal(err)
		}
		if browser {
			req.AddCookie(&http.Cookie{Name: browserCookie, Value: token})
		} else {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		before := time.Now()
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var me map[string]any
		err = json.NewDecoder(res.Body).Decode(&me)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || me["username"] != "admin" || me["role"] != "admin" {
			t.Fatalf("unexpected session response: %d, %v", res.StatusCode, err)
		}
		if me["expires_at"] != deadline.UTC().Format(time.RFC3339Nano) {
			t.Errorf("session expiry changed or missing: %v", me["expires_at"])
		}
		raw, _ := me["server_time"].(string)
		now, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil || !strings.HasSuffix(raw, "Z") || now.Before(before) || now.After(time.Now()) {
			t.Errorf("invalid UTC server time: %q", raw)
		}
		if len(res.Cookies()) != 0 || res.Header.Get("Cache-Control") != "no-store" || me["token"] != nil || me["token_hash"] != nil {
			t.Fatal("session read must not reissue or expose credentials")
		}
	}
	if n := db.reads.Load(); n != 2 {
		t.Fatalf("two requests used %d session lookups", n)
	}
	db.mu.Lock()
	unchanged := len(db.sessions) == 1 && db.sessions[key].ExpiresAt.Equal(deadline)
	db.mu.Unlock()
	if !unchanged {
		t.Fatal("reading /v1/me renewed or replaced the stored session")
	}
	setExpiry(time.Now().Add(-time.Minute))
	code, body := call(t, ts, http.MethodGet, "/v1/me", token, "")
	if code != http.StatusUnauthorized || strings.Contains(body, "expires_at") || strings.Contains(body, "server_time") {
		t.Fatalf("expired session must receive only an authentication error: %d", code)
	}
}
