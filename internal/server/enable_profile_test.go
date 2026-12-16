package server

import (
	"io"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/snapshot"
	"halocta/internal/tacacs"
)

// Keep the exchange in memory so tests can advance the clock between
// START and CONTINUE without sleeping or depending on socket deadlines.
func authExchange(t *testing.T, cfg model.Config) func([]byte, tacacs.AuthenStatus) {
	t.Helper()
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	srv := New("", testKey, mgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	sessions := map[uint32]*loginSession{}
	return func(body []byte, want tacacs.AuthenStatus) {
		t.Helper()
		response, err := srv.handleAuthen(tacacs.Header{SessionID: 501}, body, sessions, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		reply, err := tacacs.DecodeAuthenReply(response)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Status != want {
			t.Errorf("authentication status %d, want %d", reply.Status, want)
		}
	}
}

func TestEnableUsesMatchedProfile(t *testing.T) {
	cfg := testConfig(t)
	cfg.TacacsProfiles = []model.TacacsProfile{
		{Name: "readers"},
		{Name: "operations", EnablePassword: "fixture-enable"},
	}
	cfg.Policies[0].Outputs.TacacsProfileRef = "operations"
	cfg.Policies[1].Outputs.TacacsProfileRef = "readers"
	exchange := authExchange(t, cfg)
	req := &tacacs.AuthenStart{
		Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
		User: "alice", Data: []byte("secret"),
	}
	exchange(req.Encode(), tacacs.AuthenStatusPass)
	req.Service = tacacs.AuthenServiceEnable
	exchange(req.Encode(), tacacs.AuthenStatusFail)
	req.Data = []byte("fixture-enable")
	exchange(req.Encode(), tacacs.AuthenStatusPass)
	req.Type, req.Data = tacacs.AuthenTypeASCII, nil
	exchange(req.Encode(), tacacs.AuthenStatusGetPass)
	exchange((&tacacs.AuthenContinue{UserMsg: "fixture-enable"}).Encode(), tacacs.AuthenStatusPass)
	req.User, req.Type, req.Data = "bob", tacacs.AuthenTypePAP, []byte("readerpass")
	exchange(req.Encode(), tacacs.AuthenStatusPass)
	req.Data = []byte("fixture-enable")
	exchange(req.Encode(), tacacs.AuthenStatusFail)
}

func TestAccountExpiresDuringTACACSChallenge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig(t)
		expires := time.Now().Add(5 * time.Second)
		cfg.Users[3].ExpiresAt = &expires
		exchange := authExchange(t, cfg)
		req := &tacacs.AuthenStart{
			Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypeASCII,
			Service: tacacs.AuthenServiceLogin, User: "tina",
		}
		exchange(req.Encode(), tacacs.AuthenStatusGetPass)
		exchange((&tacacs.AuthenContinue{UserMsg: "tinapass"}).Encode(), tacacs.AuthenStatusGetData)
		time.Sleep(5 * time.Second)
		code, err := otp.Code(mfaSecret, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		exchange((&tacacs.AuthenContinue{UserMsg: code}).Encode(), tacacs.AuthenStatusFail)
	})
}
