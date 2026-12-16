package syslog

import (
	"net"
	"strings"
	"testing"
	"time"
)

// udpCollector captures forwarded lines on a local socket.
type udpCollector struct{ conn *net.UDPConn }

func newCollector(t *testing.T) *udpCollector {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &udpCollector{conn}
}

func (c *udpCollector) read(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 1024)
	_ = c.conn.SetReadDeadline(deadline())
	n, err := c.conn.Read(buf)
	if err != nil {
		t.Fatalf("collector read: %v", err)
	}
	return string(buf[:n])
}

func TestForwardFilterAndFormat(t *testing.T) {
	col := newCollector(t)
	port := col.conn.LocalAddr().(*net.UDPAddr).Port
	f := &Forwarder{}
	f.Update([]Target{
		{Name: "siem", Host: "127.0.0.1", Port: port, Transport: "udp", Severity: "warning", Enabled: true},
	})

	// Info is below the warning filter and must not arrive.
	f.Forward("info", "halocta", "noise")
	if line := col.drain(50); line != "" {
		t.Fatalf("info forwarded to warning target: %q", line)
	}

	f.Forward("warning", "halocta", "auth failure user=alice result=denied")
	line := col.read(t)
	if !strings.Contains(line, "<36>1 ") || !strings.Contains(line, "halocta") ||
		!strings.Contains(line, "auth failure user=alice") {
		t.Fatalf("unexpected syslog line: %q", line)
	}

	// Disabled targets receive nothing.
	f.Update([]Target{{Name: "off", Host: "127.0.0.1", Port: port, Severity: "info", Enabled: false}})
	f.Forward("err", "halocta", "dropped")
	if line := col.drain(50); line != "" {
		t.Fatalf("disabled target forwarded: %q", line)
	}
}

// deadline bounds the drain/read waits.
func deadline() (d time.Time) { return time.Now().Add(300 * time.Millisecond) }

// drain reads whatever arrived within the window, returning "" on silence.
func (c *udpCollector) drain(ms int) string {
	_ = c.conn.SetReadDeadline(time.Now().Add(time.Duration(ms) * time.Millisecond))
	buf := make([]byte, 1024)
	n, err := c.conn.Read(buf)
	if err != nil {
		return ""
	}
	return string(buf[:n])
}
