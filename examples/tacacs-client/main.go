// tacacs-client is a minimal TACACS+ client for driving Halocta Auth (or any
// tac_plus-compatible server) from the command line — handy when you do not
// have a switch at hand:
//
//	go run ./examples/tacacs-client -host 127.0.0.1:49 -key demokey \
//	    -user alice -pass secret -cmd "show version"
//
// For MFA users add -ascii (interactive login) and -otp <code>.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"halocta/internal/tacacs"
)

func main() {
	host := flag.String("host", "127.0.0.1:49", "server address")
	key := flag.String("key", "", "shared key")
	user := flag.String("user", "", "username")
	pass := flag.String("pass", "", "password")
	cmd := flag.String("cmd", "", "command to authorize (optional)")
	ascii := flag.Bool("ascii", false, "interactive ASCII login (needed for MFA)")
	otpCode := flag.String("otp", "", "TOTP code for MFA users (ASCII mode)")
	flag.Parse()

	if *user == "" || *pass == "" || *key == "" {
		log.Fatal("-user, -pass and -key are required")
	}

	conn, err := net.Dial("tcp", *host)
	if err != nil {
		log.Fatalf("dial %s: %v", *host, err)
	}
	defer conn.Close()
	sid := uint32(time.Now().UnixNano() & 0xffffffff)
	c := &client{conn: &tacacs.Conn{RW: conn, Key: []byte(*key)}, session: sid}

	// Login: PAP in one round; ASCII answers GETUSER/GETPASS/GETDATA
	// prompts (GETDATA is the MFA code question).
	start := &tacacs.AuthenStart{
		Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Service: tacacs.AuthenServiceLogin, User: *user, Port: "cli",
	}
	if *ascii {
		start.Type = tacacs.AuthenTypeASCII
	} else {
		start.Type = tacacs.AuthenTypePAP
		start.Data = []byte(*pass)
	}
	reply := c.authen(start.Encode())
	fmt.Printf("AUTHEN : %s %s\n", reply.Status, reply.ServerMsg)

	for reply.Status == tacacs.AuthenStatusGetUser ||
		reply.Status == tacacs.AuthenStatusGetPass ||
		reply.Status == tacacs.AuthenStatusGetData {
		answer := *user
		switch reply.Status {
		case tacacs.AuthenStatusGetPass:
			answer = *pass
		case tacacs.AuthenStatusGetData:
			if *otpCode == "" {
				fmt.Println("MFA code required: pass -otp <code>")
				os.Exit(1)
			}
			answer = *otpCode
		}
		reply = c.authen((&tacacs.AuthenContinue{UserMsg: answer}).Encode())
		fmt.Printf("AUTHEN : %s %s\n", reply.Status, reply.ServerMsg)
	}
	if reply.Status != tacacs.AuthenStatusPass {
		os.Exit(1)
	}

	// Shell authorization.
	args := []string{"service=shell"}
	if *cmd != "" {
		args = append(args, "cmd="+*cmd)
	}
	req := &tacacs.AuthorRequest{
		Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin,
		User: *user, Port: "cli", Args: args,
	}
	resp := c.author(req)
	fmt.Printf("AUTHOR : %s %v\n", resp.Status, resp.Args)

	// Accounting record for the login.
	acct := &tacacs.AcctRequest{
		Flags: tacacs.AcctFlagStart, Method: tacacs.AuthenMethodTacacs,
		PrivLvl: tacacs.PrivUser, Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
		User: *user, Port: "cli", Args: []string{"task_id=42", "service=shell"},
	}
	fmt.Printf("ACCT   : %s\n", c.acct(acct))

	if resp.Status != tacacs.AuthorStatusPassAdd && resp.Status != tacacs.AuthorStatusPassRepl {
		os.Exit(2)
	}
}

// client tracks sequence numbers: client packets odd, server replies even,
// both incremented by one per packet on the connection.
type client struct {
	conn    *tacacs.Conn
	session uint32
	nextSeq byte
}

func (c *client) roundTrip(pt tacacs.PacketType, body []byte) (tacacs.Header, []byte) {
	c.nextSeq += 2
	req := tacacs.Header{
		Major: tacacs.VersionMajor, Minor: tacacs.VersionMinorPlain,
		Type: pt, SeqNo: c.nextSeq - 1, Flags: tacacs.FlagUnencrypted, SessionID: c.session,
	}
	if err := c.conn.WritePacket(req, body); err != nil {
		log.Fatalf("write: %v", err)
	}
	h, resp, err := c.conn.ReadPacket()
	if err != nil {
		log.Fatalf("read: %v", err)
	}
	if h.SeqNo != req.SeqNo+1 {
		log.Fatalf("reply seq %d, want %d", h.SeqNo, req.SeqNo+1)
	}
	return h, resp
}

func (c *client) authen(body []byte) *tacacs.AuthenReply {
	_, resp := c.roundTrip(tacacs.TypeAuthen, body)
	reply, err := tacacs.DecodeAuthenReply(resp)
	if err != nil {
		log.Fatalf("decode authen reply: %v", err)
	}
	return reply
}

func (c *client) author(req *tacacs.AuthorRequest) *tacacs.AuthorResponse {
	_, body := c.roundTrip(tacacs.TypeAuthor, req.Encode())
	resp, err := tacacs.DecodeAuthorResponse(body)
	if err != nil {
		log.Fatalf("decode author reply: %v", err)
	}
	return resp
}

func (c *client) acct(req *tacacs.AcctRequest) tacacs.AcctStatus {
	_, body := c.roundTrip(tacacs.TypeAcct, req.Encode())
	reply, err := tacacs.DecodeAcctReply(body)
	if err != nil {
		log.Fatalf("decode acct reply: %v", err)
	}
	return reply.Status
}
