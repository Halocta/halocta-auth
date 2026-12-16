package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAskServiceBelievesOnlyItsOwn: the agent takes an answer for its
// service's only when the service and the node in it are its own — another
// daemon's diagnostics may sit on the same port, as a node deployed next
// to a standalone engine found.
func TestAskServiceBelievesOnlyItsOwn(t *testing.T) {
	a := &agent{client: &http.Client{}}
	a.state.NodeID = "n1"
	cases := map[string]struct {
		body string
		want bool
	}{
		"its own service, its own node":   {`{"service":"tacacs","node":"n1","identity_sources":[{"name":"ad","state":"down"}]}`, true},
		"another daemon on the same port": {`{"service":"tacacs","node":"someone-else","authen_total":3}`, false},
		"another service":                 {`{"service":"radius","node":"n1"}`, false},
		"nothing saying whose it is":      {`{"authen_total":3}`, false},
		"not JSON":                        {`<html>`, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			var out serviceAnswer
			if got := a.askService(context.Background(), "tacacs", srv.URL, &out); got != tc.want {
				t.Errorf("askService = %v, want %v", got, tc.want)
			}
			if tc.want && (len(out.Sources) != 1 || out.Sources[0].Name != "ad") {
				t.Errorf("answer = %+v, want the one source", out.Sources)
			}
		})
	}
}
