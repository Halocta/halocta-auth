package model

import "testing"

func TestAcctEventEvent(t *testing.T) {
	cases := []struct {
		name string
		ev   AcctEvent
		want string
	}{
		{"active session update", AcctEvent{Kind: "update"}, "session-start"},
		{"explicit start", AcctEvent{Kind: "start"}, "session-start"},
		{"IOS exec stop", AcctEvent{Kind: "stop"}, "session-end"},
		{"command", AcctEvent{Kind: "stop", Cmd: "show clock"}, "command"},
		{"command reported with start flag", AcctEvent{Kind: "start", Cmd: "reload"}, "command"},
	}
	for _, c := range cases {
		if got := c.ev.Event(); got != c.want {
			t.Errorf("%s: Event() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAcctEventArg(t *testing.T) {
	ev := AcctEvent{Args: []string{"task_id=90", "timezone=0", "service=shell", "elapsed_time=5"}}
	if got := ev.Arg("elapsed_time"); got != "5" {
		t.Errorf("Arg(elapsed_time) = %q, want 5", got)
	}
	if got := ev.Arg("task_id"); got != "90" {
		t.Errorf("Arg(task_id) = %q, want 90", got)
	}
	if got := ev.Arg("time"); got != "" {
		t.Errorf("Arg(time) = %q, want empty (prefix is not a match)", got)
	}
	if got := ev.Arg("missing"); got != "" {
		t.Errorf("Arg(missing) = %q, want empty", got)
	}
}

func TestPortalPageBrandDefaults(t *testing.T) {
	for _, c := range []struct{ stored, want string }{
		{"", "Halocta Auth · 网络接入"},
		{"  ", "Halocta Auth · 网络接入"},
		{"Example 企业网络", "Example 企业网络"},
	} {
		page := PortalPage{Brand: c.stored, Logo: "tenant-logo", Title: "企业网络"}
		got := page.WithDefaults()
		if got.Brand != c.want || got.Logo != page.Logo || got.Title != page.Title {
			t.Errorf("WithDefaults for %q returned %+v", c.stored, got)
		}
	}
}
