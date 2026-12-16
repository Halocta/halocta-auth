package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestNewLocalUserExpiry(t *testing.T) {
	ts, ms, _ := testServer(t)
	ms.admins["operator"] = AdminAccount{Username: "operator", Hash: ms.admins["admin"].Hash, Role: "policy_admin"}
	token := login(t, ts, "admin", "password1")
	operator := login(t, ts, "operator", "password1")
	future := time.Now().In(time.FixedZone("UTC+8", 8*60*60)).Truncate(time.Second).Add(7 * 24 * time.Hour)
	post := func(as, value string, want int) {
		t.Helper()
		payload := `{"username":"trainee","password":"training-day","groups":["training"],"expires_at":` + value + `}`
		if code, _ := call(t, ts, http.MethodPost, "/v1/users", as, payload); code != want {
			t.Fatalf("create with expiry %s: got %d, want %d", value, code, want)
		}
	}
	valid, _ := json.Marshal(future)
	post(operator, string(valid), 403)
	post(token, `"2000-01-01T00:00:00Z"`, 400)
	post(token, `"not-a-date"`, 400)
	post(token, `123`, 400)
	post(token, string(valid), 201)
	post(token, "null", 409)
	cfg, _, err := ms.LoadConfig(context.Background())
	if err != nil || len(cfg.Users) != 1 || cfg.Users[0].ExpiresAt == nil || !cfg.Users[0].ExpiresAt.Equal(future) {
		t.Fatal("creation did not retain the expiry or a duplicate replaced it", err)
	}
}
