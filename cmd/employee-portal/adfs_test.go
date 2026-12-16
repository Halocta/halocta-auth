package main

import (
	"context"
	"net/http/httptest"
	"net/url"
	"halocta/internal/model"
	"halocta/internal/store"
	"strings"
	"testing"
	"time"
)

type testFederation struct {
	store.JSONFile
	cfg model.ADFSConnection
}

func (d testFederation) ADFS(context.Context, bool) (model.ADFSConnection, error) { return d.cfg, nil }

func TestADFSLoginBoundToSourceAndRevision(t *testing.T) {
	p := portal{sso: &oidcProvider{}, directory: testFederation{cfg: model.ADFSConnection{Enabled: true, Source: "staff", Revision: 2}}}
	for _, tc := range []struct {
		s  string
		r  int64
		ok bool
	}{{"local", 0, true}, {"staff", 0, false}, {"staff", 1, false}, {"staff", 2, true}, {"other", 2, false}} {
		if got := p.methodAllowed(context.Background(), tc.s, tc.r); got != tc.ok {
			t.Fatalf("%s revision %d accepted=%v", tc.s, tc.r, got)
		}
	}
}
func TestADFSCallbackBoundToBrowserAndSingleUse(t *testing.T) {
	state := token()
	browser := token()
	p := portal{}
	v := adfsLogin{Browser: digest(browser), Until: time.Now().Add(time.Minute), Revision: 2}
	if e := p.state.put(t.Context(), "federation", digest(state), v, v.Until); e != nil {
		t.Fatal(e)
	}
	callback := func(cookie string) int {
		r := httptest.NewRequest("POST", "https://portal.example"+adfsPath+"callback", strings.NewReader(url.Values{"state": {state}, "code": {"test"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(adfsCookie(cookie, 300))
		w := httptest.NewRecorder()
		p.adfsCallback(w, r)
		return w.Code
	}
	if callback("different") != 400 || !p.state.get(t.Context(), "federation", digest(state), &v) {
		t.Fatal("unrelated browser consumed a login")
	}
	if callback(browser) != 403 || p.state.get(t.Context(), "federation", digest(state), &v) {
		t.Fatal("pending callback survived or accepted disabled trust")
	}
	if callback(browser) != 400 {
		t.Fatal("replayed callback")
	}
}
