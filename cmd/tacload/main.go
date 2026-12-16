// tacload is a load generator for a running tacacsd: N workers drive full
// device sessions (dial, PAP authentication, exec authorization, command
// authorization, stop accounting) and report throughput and latency
// percentiles. It complements the single-shot examples/tacacs-client —
// use it to size deployments or to check regressions under concurrency:
//
//	go run ./cmd/tacload -host 127.0.0.1:49 -key demokey \
//	    -user alice -pass secret -c 32 -n 100
package main

import (
	"flag"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"halocta/internal/tacacs"
)

func main() {
	host := flag.String("host", "127.0.0.1:49", "server address")
	key := flag.String("key", "", "shared key")
	user := flag.String("user", "", "username")
	pass := flag.String("pass", "", "password")
	cmd := flag.String("cmd", "show version", "command to authorize")
	c := flag.Int("c", 16, "concurrent workers")
	n := flag.Int("n", 50, "sessions per worker")
	flag.Parse()

	lat := make([][]time.Duration, *c)
	var done, fails atomic.Int64
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *c; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < *n; i++ {
				t0 := time.Now()
				if err := session(*host, *key, *user, *pass, *cmd); err != nil {
					fails.Add(1)
				}
				lat[w] = append(lat[w], time.Since(t0))
				done.Add(1)
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)

	all := []time.Duration{}
	for _, l := range lat {
		all = append(all, l...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	pct := func(p float64) time.Duration {
		if len(all) == 0 {
			return 0
		}
		return all[int(float64(len(all)-1)*p)]
	}
	fmt.Printf("sessions=%d fails=%d elapsed=%s  %.0f sessions/s\n",
		done.Load(), fails.Load(), elapsed.Round(time.Millisecond),
		float64(done.Load())/elapsed.Seconds())
	if len(all) > 0 {
		fmt.Printf("latency  p50=%s p90=%s p99=%s max=%s\n",
			pct(0.50).Round(time.Millisecond), pct(0.90).Round(time.Millisecond),
			pct(0.99).Round(time.Millisecond), all[len(all)-1].Round(time.Millisecond))
	}
}

// session runs one device session end to end on its own TCP connection.
func session(host, key, user, pass, cmd string) error {
	conn, err := net.Dial("tcp", host)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl := &client{conn: &tacacs.Conn{RW: conn, Key: []byte(key)},
		session: uint32(time.Now().UnixNano()&0xffffffff) + uint32(time.Now().Nanosecond()%1e6)}

	start := &tacacs.AuthenStart{
		Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
		User: user, Port: "load", Data: []byte(pass),
	}
	h, p, err := cl.roundTrip(tacacs.TypeAuthen, start.Encode())
	if err != nil {
		return err
	}
	r, err := tacacs.DecodeAuthenReply(p)
	if err != nil || r.Status != tacacs.AuthenStatusPass {
		return fmt.Errorf("authen: status=%d hdr=%v", r.Status, h)
	}
	if _, p, err = cl.roundTrip(tacacs.TypeAuthor, (&tacacs.AuthorRequest{
		Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
		User: user, Port: "load", Args: []string{"service=shell"},
	}).Encode()); err != nil {
		return err
	}
	if _, p, err = cl.roundTrip(tacacs.TypeAuthor, (&tacacs.AuthorRequest{
		Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
		User: user, Port: "load", Args: []string{"service=shell", "cmd=" + cmd, "cmd-arg=<cr>"},
	}).Encode()); err != nil {
		return err
	}
	if _, p, err = cl.roundTrip(tacacs.TypeAcct, (&tacacs.AcctRequest{
		Flags: tacacs.AcctFlagStop, Method: tacacs.AuthenMethodTacacs,
		PrivLvl: tacacs.PrivUser, Type: tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceLogin, User: user, Port: "load",
		Args: []string{"task_id=1", "service=shell", "elapsed_time=1"},
	}).Encode()); err != nil {
		return err
	}
	if _, err = tacacs.DecodeAcctReply(p); err != nil {
		return err
	}
	return nil
}

// client mirrors examples/tacacs-client's sequence bookkeeping.
type client struct {
	conn    *tacacs.Conn
	session uint32
	nextSeq byte
}

func (c *client) roundTrip(pt tacacs.PacketType, body []byte) (tacacs.Header, []byte, error) {
	c.nextSeq += 2
	req := tacacs.Header{
		Major: tacacs.VersionMajor, Minor: tacacs.VersionMinorPlain,
		Type: pt, SeqNo: c.nextSeq - 1, SessionID: c.session,
	}
	if err := c.conn.WritePacket(req, body); err != nil {
		return tacacs.Header{}, nil, err
	}
	return c.conn.ReadPacket()
}
