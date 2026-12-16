package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"halocta/internal/portalingress"
)

type configuration struct {
	portalingress.Config
	Listen         string `json:"listen"`
	CertFile       string `json:"cert_file"`
	KeyFile        string `json:"key_file"`
	UpstreamCAFile string `json:"upstream_ca_file"`
}

func main() {
	path := flag.String("config", "/etc/halocta/portal-ingress.json", "unified guest Portal configuration")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, *path); err != nil {
		log.Fatal(err)
	}
}

func serve(ctx context.Context, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var cfg configuration
	if err := decoder.Decode(&cfg); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil || (cfg.CertFile == "") != (cfg.KeyFile == "") ||
		(cfg.CertFile == "" && !net.ParseIP(host).IsLoopback()) {
		return errors.New("Portal ingress requires TLS, or a loopback listener behind an HTTPS proxy")
	}
	var roots *x509.CertPool
	if cfg.UpstreamCAFile != "" {
		pem, err := os.ReadFile(cfg.UpstreamCAFile)
		if err != nil {
			return err
		}
		roots, err = x509.SystemCertPool()
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("upstream_ca_file contains no certificates")
		}
	}
	handler, err := portalingress.New(cfg.Config, roots)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 << 10,
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("guest Portal ingress listening on %s for %s", listener.Addr(), cfg.Origin)
	if cfg.CertFile != "" {
		err = server.ServeTLS(listener, cfg.CertFile, cfg.KeyFile)
	} else {
		err = server.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
