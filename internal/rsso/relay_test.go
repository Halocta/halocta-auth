package rsso

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"halocta/internal/model"
)

func TestForwardLifecycle(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const secret = "receiver-test"
	target := model.AccountingTarget{ID: "fw", Kind: "fortigate", Address: "127.0.0.1", Port: listener.LocalAddr().(*net.UDPAddr).Port, Secret: secret, Enabled: true, Groups: []string{"Employees"}}
	generic := target
	generic.ID = "other"
	generic.Kind = "radius"
	generic.Groups = nil
	targets := func() []model.AccountingTarget { return []model.AccountingTarget{target, generic} }
	dir := t.TempDir()
	open := func() *Relay {
		r, err := Open(dir, targets, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := open()
	record := func(e Event) {
		t.Helper()
		if err := r.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-time.Minute).Unix()
	e := Event{Sender: "192.0.2.1", NAS: "192.0.2.2", ID: "1", User: "alice", Station: "aa-bb-cc-dd-ee-ff", Group: []byte("Employees"), Status: "start", At: at}
	record(e)
	if s := r.Status()["fw"]; s.Pending != 0 || s.LastSkip != "missing-ip" {
		t.Fatal(s)
	}
	e.IP = "192.0.2.34"
	e.Status = "update"
	e.Group = nil
	e.User = ""
	e.At++
	record(e)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r = open()
	defer r.Close()
	receive := func(target model.AccountingTarget, name string, kind rfc2866.AcctStatusType, group string) {
		t.Helper()
		result := make(chan error, 1)
		go func() { _, err := r.deliver(context.Background(), target); result <- err }()
		buf := make([]byte, 4096)
		listener.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := listener.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !radius.IsAuthenticRequest(buf[:n], []byte(secret)) {
			t.Fatal("invalid request authenticator")
		}
		p, err := radius.Parse(buf[:n], []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		if p.Code != radius.CodeAccountingRequest || rfc2866.AcctStatusType_Get(p) != kind || rfc2865.UserName_GetString(p) != name || rfc2865.FramedIPAddress_Get(p).String() != e.IP || rfc2865.Class_GetString(p) != group || rfc2865.ProxyState_GetString(p) != Marker {
			t.Fatal("incorrect forwarded attributes", p)
		}
		response, err := p.Response(radius.CodeAccountingResponse).Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = listener.WriteToUDP(response, from); err != nil {
			t.Fatal(err)
		}
		if err = <-result; err != nil {
			t.Fatal(err)
		}
	}
	receive(target, "alice", 1, "Employees")
	receive(generic, "alice", 1, "Employees")
	old := e
	e.ID = "2"
	e.User = "bob"
	e.Status = "start"
	e.Group = []byte("Employees")
	e.At++
	record(e)
	old.Status = "stop"
	old.At = e.At + 1
	record(old)
	receive(target, "bob", 1, "Employees")
	e.Status = "stop"
	e.IP = ""
	e.User = ""
	e.At += 2
	record(e)
	e.IP = "192.0.2.34"
	receive(target, "bob", 2, "Employees")
	if s := r.Status()["fw"]; s.Pending != 0 || s.Sent != 3 || s.LastAck == 0 {
		t.Fatal(s)
	}
	e.ID = "3"
	e.User = "carol"
	e.Status = "start"
	e.Group = nil
	e.Station = ""
	e.At++
	record(e)
	if s := r.Status()["fw"]; s.Pending != 0 || s.LastSkip != "missing-class" {
		t.Fatal(s)
	}
	receive(generic, "carol", 1, "")
	e.ID, e.User, e.Station = "4", "dave", "11-22-33-44-55-66"
	e.Group = []byte("Employees")
	e.At++
	record(e)
	receive(target, "dave", 1, "Employees")
	e.ID, e.User, e.Group = "5", "guest", []byte("Visitors")
	e.At++
	record(e)
	receive(target, "dave", 2, "Employees")
}

func TestInvalidAckRetainsDelivery(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fw := model.AccountingTarget{ID: "sophos", Kind: "sophos", Address: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, Secret: "correct", Enabled: true}
	r, err := Open(t.TempDir(), func() []model.AccountingTarget { return []model.AccountingTarget{fw} }, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	err = r.Record(Event{Sender: "192.0.2.1", User: "a", IP: "192.0.2.10", ID: "x", Status: "start"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var data [4096]byte
		n, peer, err := conn.ReadFrom(data[:])
		if err != nil {
			done <- err
			return
		}
		p, err := radius.Parse(data[:n], []byte("incorrect"))
		if err != nil {
			done <- err
			return
		}
		reply, err := p.Response(radius.CodeAccountingResponse).Encode()
		if err == nil {
			_, err = conn.WriteTo(reply, peer)
		}
		done <- err
	}()
	_, err = r.deliver(context.Background(), fw)
	if err == nil {
		t.Fatal("accepted forged response")
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if s := r.Status()["sophos"]; s.Pending != 1 || s.Sent != 0 || s.Error == "" {
		t.Fatal(s)
	}
}
