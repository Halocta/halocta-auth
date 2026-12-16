package devmgmt

// Live check against real devices. It runs only when told to, by
// environment variables — never in an ordinary test run:
//
//	LAB_IOS=user:password@host[:port]     (also LAB_NXOS, LAB_ASA, LAB_HUAWEI)
//	LAB_SERVERS=198.51.100.7               the platform's addresses, as a
//	                                       device names them in its configuration
//	LAB_CMD='show clock;;show version?'    commands to run instead; one ending
//	                                       in "?" asks the device for help
//
// Without LAB_CHANGE it only logs in and reads: each device is shown its
// plan, so to speak, and nothing is written. With LAB_CHANGE=<key> the key
// is really put into the devices — give the key they already have, to see
// the whole way without changing anything. LAB_TRACE prints every byte.

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func labTarget(t *testing.T, name string) (Target, bool) {
	spec := os.Getenv(name)
	if spec == "" {
		return Target{}, false
	}
	at := strings.LastIndex(spec, "@")
	if at < 0 {
		t.Fatalf("%s: user:password@host[:port]", name)
	}
	addr, login := spec[at+1:], spec[:at]
	target := Target{Address: addr, Timeout: 20 * time.Second}
	if i := strings.Index(login, ":"); i >= 0 {
		target.User, target.Password = login[:i], login[i+1:]
	}
	if i := strings.Index(addr, ":"); i >= 0 {
		target.Address = addr[:i]
		fmt.Sscanf(addr[i+1:], "%d", &target.Port)
	}
	return target, true
}

func TestLive(t *testing.T) {
	devices := []string{"LAB_IOS", "LAB_NXOS", "LAB_ASA", "LAB_HUAWEI"}
	key := os.Getenv("LAB_CHANGE")
	servers := strings.Split(os.Getenv("LAB_SERVERS"), ",")
	if os.Getenv("LAB_TRACE") != "" {
		trace = func(b []byte) { fmt.Printf("%q\n", b) }
	}
	for _, env := range devices {
		target, ok := labTarget(t, env)
		if !ok {
			continue
		}
		t.Run(env, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			s, err := Connect(ctx, target)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer s.Close()
			t.Logf("host key: %s", Fingerprint(s.HostKey()))
			platform, err := whatIs(s)
			if err != nil {
				t.Fatalf("what is it: %v", err)
			}
			t.Logf("platform: %s, prompt: %q", platform, s.Prompt())

			if cmd := os.Getenv("LAB_CMD"); cmd != "" {
				for _, c := range strings.Split(cmd, ";;") {
					if strings.HasSuffix(c, "?") { // asking for help: the line is not run
						_ = s.send(c)
						var got string
						for range 40 {
							n, text, err := s.wait([]*regexp.Regexp{s.prompt, moreRe}, 1500*time.Millisecond)
							got += text
							if n != 1 {
								if err != nil {
									_ = s.send("")
								}
								break
							}
							_ = s.send(" ")
						}
						t.Logf("help %q:\n%s", c, got)
						s.drain()
						continue
					}
					out, err := s.Run(c, answer{})
					t.Logf("cmd %q:\n%s\n(err=%v)", c, out, err)
				}
				return
			}

			d := drivers[platform]
			r, err := prepare(s, d, target)
			t.Logf("lived without: %q narrow=%v", r.lived, r.narrow)
			if err != nil {
				t.Fatalf("prepare: %v", err)
			}
			t.Logf("config:\n%s", r.config)
			plan, err := d.plan(r.config, servers, "NEWKEY")
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			t.Logf("plan: %q", plan)
			if key == "" {
				// What the probe does, said out loud: it is only a login that
				// is bound to be refused.
				if probe := d.probe(plan, r.narrow); probe != "" {
					out, err := s.Run(probe, answer{})
					t.Logf("probe %q: %q err=%v", probe, out, err)
				}
				return
			}
			s.Close()
			// LAB_SERVERS names the addresses that are the platform's own.
			ours := func(_ []string, a string) bool { return slices.Contains(servers, a) }
			rep, err := ChangeKey(ctx, target, "", ours, key)
			t.Logf("servers: %+v", rep.Servers)
			t.Logf("report: %+v", rep)
			if err != nil {
				t.Fatalf("change: %v", err)
			}
		})
	}
}
