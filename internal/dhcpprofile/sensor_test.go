//go:build linux

package dhcpprofile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/spool"
)

func TestBoundedCacheAndRate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var d dedupe
	var first [32]byte
	for i := 0; i < maxRecent+5; i++ {
		var v [8]byte
		binary.BigEndian.PutUint64(v[:], uint64(i))
		k := sha256.Sum256(v[:])
		if i == 0 {
			first = k
		}
		d.remember(k, now)
		if !d.seen(k, now.Add(time.Minute)) || d.seen(k, now.Add(retention)) {
			t.Fatal("bad dedup window")
		}
	}
	if len(d.m) != maxRecent || d.seen(first, now) {
		t.Fatal("FIFO must stay bounded")
	}
	var b bucket
	for i := 0; i < 100; i++ {
		if !b.take(now, 50, 100) {
			t.Fatal("burst suppressed")
		}
	}
	if b.take(now, 50, 100) || !b.take(now.Add(time.Second/50), 50, 100) {
		t.Fatal("rate exceeded or refill failed")
	}
}

func TestSpoolCapacityAndRecovery(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q, err := spool.Open(ctx, root, spool.KindDHCPObservation)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	now := time.Now()
	x := exporter{root: root, queue: q, checked: now, queuedBytes: maxQueuedBytes}
	e := model.DHCPObservation{Network: "unit", Generation: 2, Source: "server", MAC: "02:01:02:03:04:05"}
	if err = x.write(e, now); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := spool.PendingDir(root, spool.KindDHCPObservation); n != 0 {
		t.Fatal("persisted beyond cap")
	}
	if err = x.write(e, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err = x.write(e, now.Add(time.Minute+time.Second)); err != nil {
		t.Fatal(err)
	}
	e.VendorClass = "MSFT 5.0"
	if err = x.write(e, now.Add(time.Minute+2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, _, _ := spool.PendingDir(root, spool.KindDHCPObservation); n != 2 {
		t.Fatalf("want 2 records after recovery, dedup and enrichment; got %d", n)
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	end := time.Now().Add(4 * time.Second)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("timed out waiting for test condition")
}

// The relay test only sends to loopback, on ephemeral ports. The packet-socket
// tests require an isolated Linux namespace with only lo and CAP_NET_RAW.
func TestLoopbackSensor(t *testing.T) {
	for _, mode := range []string{"relay", "mirror", "server"} {
		t.Run(mode, func(t *testing.T) {
			raw := mode != "relay"
			if raw {
				if os.Getenv("HALOCTA_TEST_PACKET_SOCKET") != "1" {
					t.Skip("run in isolated Linux network namespace with CAP_NET_RAW")
				}
				ifs, err := net.Interfaces()
				if err != nil {
					t.Fatal(err)
				}
				for _, i := range ifs {
					if i.Name != "lo" {
						t.Fatal("packet socket tests require an isolated namespace containing only lo")
					}
				}
			}
			in := Input{Network: "test", Generation: 4, Mode: mode, Interface: "lo", Subnet: "192.0.2.0/24"}
			// This UDP socket is a stand-in for an independently running Kea service.
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			if raw {
				addr.Port = 67
			}
			service, err := net.ListenUDP("udp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			dst := service.LocalAddr().(*net.UDPAddr)
			if raw {
				defer service.Close()
			} else {
				service.Close()
				in.Listen = dst.String()
				in.Relay = []string{"127.0.0.1"}
			}
			root := t.TempDir()
			ready := filepath.Join(root, "ready")
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- Run(ctx, Config{Inputs: []Input{in}}, root, ready) }()
			stopped := false
			defer func() {
				cancel()
				if !stopped {
					if err := <-done; err != nil {
						t.Error(err)
					}
				}
			}()
			waitFor(t, func() bool { b, _ := os.ReadFile(ready); return string(b) == "ready\n" })
			local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			if raw {
				local.Port = 68
			}
			c, err := net.ListenUDP("udp4", local)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			p := packet(option(55, []byte{1, 3, 6}), option(60, []byte("android-dhcp-14")), option(50, []byte{192, 0, 2, 18}), option(82, []byte("private-client-circuit")))
			if !raw {
				copy(p[24:], []byte{192, 0, 2, 1})
				// An untrusted relay cannot publish a device by claiming the same giaddr.
				other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
				if err != nil {
					t.Fatal(err)
				}
				spoof := bytes.Clone(p)
				spoof[33] = 99
				_, err = other.WriteToUDP(spoof, dst)
				other.Close()
				if err != nil {
					t.Fatal(err)
				}
				noGi := bytes.Clone(spoof)
				clear(noGi[24:28])
				if _, err = c.WriteToUDP(noGi, dst); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 3; i++ {
				p[7] = byte(i)
				if _, err = c.WriteToUDP(p, dst); err != nil {
					t.Fatal(err)
				}
			}
			if raw {
				service.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 2000)
				n, _, err := service.ReadFromUDP(buf)
				first := bytes.Clone(p)
				first[7] = 0
				if err != nil || !bytes.Equal(buf[:n], first) {
					t.Fatalf("normal service did not receive the complete request: %v", err)
				}
			}
			waitFor(t, func() bool {
				n, _, err := spool.PendingDir(root, spool.KindDHCPObservation)
				return err == nil && n == 1
			})
			c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err = c.ReadFromUDP(make([]byte, 512)); err == nil {
				t.Fatal("sensor sent a DHCP response")
			}
			cancel()
			err = <-done
			stopped = true
			if err != nil {
				t.Fatal(err)
			}
			segs, err := spool.Segments(root, spool.KindDHCPObservation)
			if err != nil || len(segs) != 1 {
				t.Fatalf("segments %v %v", segs, err)
			}
			recs, err := spool.Read(segs[0])
			if err != nil || len(recs) != 1 {
				t.Fatalf("records %d %v", len(recs), err)
			}
			var e model.DHCPObservation
			if err = json.Unmarshal(recs[0].Event, &e); err != nil {
				t.Fatal(err)
			}
			if e.Network != "test" || e.Generation != 4 || e.Source != mode || e.OSFamily != "Android" || e.MAC != "02:01:02:03:04:05" || e.IP != "" || e.ObservedAt.IsZero() || !slices.Equal(e.ParameterList, []int{1, 3, 6}) || strings.Contains(string(recs[0].Event), "private-client-circuit") {
				t.Fatalf("unexpected persisted observation %+v", e)
			}
		})
	}
}
