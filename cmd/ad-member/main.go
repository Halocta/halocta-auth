// ad-member serves one Samba member on its shared, private management socket.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"halocta/internal/adjoin"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	socket := flag.String("socket", adjoin.LegacySocket, "local management socket")
	script := flag.String("member-script", "/opt/halocta/winbind-member.sh", "installed member entrypoint")
	flag.Parse()
	m := adjoin.Member{Target: adjoin.Target{Realm: os.Getenv("HALOCTA_WINBIND_REALM"), Machine: os.Getenv("HALOCTA_WINBIND_MACHINE")}, Domain: os.Getenv("HALOCTA_WINBIND_DOMAIN")}
	if m.Realm == "" || m.Machine == "" || m.Domain == "" {
		log.Fatal("missing Samba member configuration")
	}
	if err := os.MkdirAll(filepath.Dir(*socket), 0750); err != nil {
		log.Fatal(err)
	}
	// Refuse a second process serving the same membership.
	lock, err := os.OpenFile(*socket+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatal(err)
	}
	if st, err := os.Lstat(*socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			log.Fatal("management path is not a socket")
		}
		if err = os.Remove(*socket); err != nil {
			log.Fatal(err)
		}
	}
	syscall.Umask(0077)
	ln, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatal(err)
	}
	var busy sync.Mutex
	var probeMu sync.Mutex
	probeState := "checking"
	var nextProbe time.Time
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		report := m
		_, err := os.Stat("/var/lib/samba/private/halocta-joined")
		switch {
		case errors.Is(err, os.ErrNotExist):
			report.State = "unjoined"
		default:
			probeMu.Lock()
			if time.Now().After(nextProbe) {
				nextProbe = time.Now().Add(25 * time.Second)
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					state := "joined"
					if exec.CommandContext(ctx, "wbinfo", "-t").Run() != nil {
						state = "trust_error"
						if ctx.Err() != nil {
							state = "check_timeout"
						}
					}
					probeMu.Lock()
					probeState = state
					probeMu.Unlock()
				}()
			}
			report.State = probeState
			probeMu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(report)
	})
	mux.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		var q adjoin.LocalRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&q) != nil || !strings.EqualFold(q.Realm, m.Realm) || q.Machine != m.Machine || q.Username == "" || q.Password == "" || strings.ContainsAny(q.Username, "%\r\n\x00") || strings.ContainsAny(q.Password, "\r\n\x00") {
			http.Error(w, "invalid join request", 400)
			return
		}
		if !busy.TryLock() {
			http.Error(w, "join in progress", 409)
			return
		}
		defer busy.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", *script, "join", q.Username)
		cmd.Stdin = strings.NewReader(q.Password + "\n")
		out, err := cmd.CombinedOutput()
		result := "joined"
		if err != nil {
			msg := strings.ToLower(string(out))
			switch {
			case strings.Contains(msg, "existing machine trust"):
				result = "trust_error"
			case strings.Contains(msg, "access_denied") || strings.Contains(msg, "access is denied") || strings.Contains(msg, "insufficient access") || strings.Contains(msg, "denied"):
				result = "permission_denied"
			case strings.Contains(msg, "logon_failure") || strings.Contains(msg, "logon failure") || strings.Contains(msg, "credentials") || strings.Contains(msg, "password"):
				result = "credentials_or_permissions"
			default:
				result = "join_failed"
			}
		}
		if result == "joined" {
			probeMu.Lock()
			probeState = "joined"
			nextProbe = time.Now().Add(25 * time.Second)
			probeMu.Unlock()
		}
		clear(out)
		_ = json.NewEncoder(w).Encode(result)
	})
	server := http.Server{Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	log.Fatal(server.Serve(ln))
}
