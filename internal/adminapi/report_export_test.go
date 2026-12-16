package adminapi

import (
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/store"
)

type reviewExportStore struct{ *memStore }

func (m *reviewExportStore) ExportReview(_ context.Context, from, until time.Time, emit func(string, store.ReviewEvent) error) error {
	return emit("authentication_failure", store.ReviewEvent{
		Time: from.Add(time.Minute), Actor: "amy", Protocol: "sso", Object: "报表,审阅", Outcome: "denied",
	})
}

func TestReviewEvidenceCSV(t *testing.T) {
	api := NewServer(&reviewExportStore{newMemStore(t)}, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	const path = "/v1/reports/evidence.csv?from=2026-12-15T00:00:00Z&until="
	const until = "2026-12-16T00:00:00Z"
	if code, _ := call(t, ts, http.MethodGet, path+until, "", ""); code != 401 {
		t.Fatalf("unauthenticated export: %d", code)
	}
	token := login(t, ts, "admin", "password1")
	for _, end := range []string{"invalid", "2026-12-15T00:00:00Z", "2027-03-16T00:00:00Z"} {
		if code, _ := call(t, ts, http.MethodGet, path+end, token, ""); code != 400 {
			t.Errorf("invalid period ending %q: %d", end, code)
		}
	}
	code, body := call(t, ts, http.MethodGet, path+until, token, "")
	if code != 200 {
		t.Fatalf("export failed: %d", code)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, "\uFEFF"))).ReadAll()
	want := []string{"2026-12-15T00:00:00Z", until, "authentication_failure", "2026-12-15T00:01:00Z", "amy", "sso", "", "报表,审阅", "denied", ""}
	if err != nil || len(rows) != 2 || !slices.Equal(rows[1], want) {
		t.Fatalf("unexpected CSV data %q: %v", rows, err)
	}
}
