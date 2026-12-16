// radiusgen renders the FreeRADIUS configuration from the Halocta Auth
// configuration (docs/design.md, section 3.2): clients.conf with the devices'
// RADIUS shared secrets (written 0600), the rlm_rest bridges to the
// auth-sidecar, and the virtual servers. The rendering is in
// internal/freeradius; a site node's agent writes the same files from its
// local snapshot.
//
//	radiusgen -pg-dsn "$DSN" -out /etc/raddb/halocta -sidecar-uri http://127.0.0.1:8481
//
// What needs doing afterwards depends on what changed. Users and policies
// are the sidecar's: nothing. The devices and their secrets are FreeRADIUS's,
// and it reads the clients when it starts — SIGHUP makes it read the modules
// and the virtual servers again, not the clients (measured on 3.2.7) — so
// FreeRADIUS has to be started again: -restart-cmd does that, each time the
// clients change.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"halocta/internal/freeradius"
	"halocta/internal/store"
)

func main() {
	pgDSN := flag.String("pg-dsn", os.Getenv("HALOCTA_PG_DSN"), "PostgreSQL DSN")
	configPath := flag.String("config", "", "JSON config file (alternative to -pg-dsn)")
	out := flag.String("out", "/etc/raddb/halocta", "output directory")
	sidecarURI := flag.String("sidecar-uri", "http://127.0.0.1:8481", "auth-sidecar base URI")
	certDir := flag.String("cert-dir", "/etc/raddb/certs", "directory of the EAP server certificate (server.key, server.pem, ca.pem)")
	crlDir := flag.String("radius-crl-dir", os.Getenv("HALOCTA_RADIUS_CRL_DIR"), "directory with client and machine OpenSSL-hashed CRL subdirectories for strict EAP-TLS validation")
	hupPid := flag.Int("hup-pid", 0, "send SIGHUP to this radiusd pid when a module or virtual server file changes (the clients are not read again on HUP)")
	restartCmd := flag.String("restart-cmd", os.Getenv("HALOCTA_RESTART_CMD"),
		"shell command that starts FreeRADIUS again, run whenever the clients change (e.g. \"docker restart freeradius\" or \"systemctl restart freeradius\")")
	watch := flag.Bool("watch", false, "keep running and re-render when the config version changes")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *crlDir != "" && !filepath.IsAbs(*crlDir) {
		logger.Error("-radius-crl-dir must be an absolute path")
		os.Exit(1)
	}
	if *pgDSN == "" && *configPath == "" {
		logger.Error("need -pg-dsn or -config")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var src store.ConfigSource
	if *pgDSN != "" {
		pg, err := store.OpenPG(ctx, *pgDSN)
		if err != nil {
			logger.Error("postgres", "err", err)
			os.Exit(1)
		}
		defer pg.Close()
		src = pg
	} else {
		src = store.JSONFile{Path: *configPath}
	}

	render := func() {
		cfg, version, err := src.LoadConfig(ctx)
		if err != nil {
			logger.Error("config load failed", "err", err)
			return
		}
		clients, problems := freeradius.Clients(cfg)
		for _, p := range problems {
			logger.Warn("left out of FreeRADIUS", "device problem", p)
		}
		dictionary, err := freeradius.Dictionary(cfg.RadiusDictionary)
		if err != nil {
			logger.Error("render failed", "err", err)
			return
		}
		dictionaryChanged, err := freeradius.WriteIfChanged(filepath.Join(*out, freeradius.DictionaryFile), 0o644, dictionary)
		if err != nil {
			logger.Error("render failed", "err", err)
			return
		}
		clientsPath := filepath.Join(*out, freeradius.ClientsFile)
		// Whether a server could already be running with the file as it
		// was: written for the first time, there is nothing to start again.
		_, statErr := os.Stat(clientsPath)
		clientsChanged, err := freeradius.WriteIfChanged(clientsPath, 0o600, clients)
		if err != nil {
			logger.Error("render failed", "err", err)
			return
		}
		othersChanged := false
		ttls := cfg.Site != nil && cfg.Site.RadiusTTLSPAP
		files := freeradius.Static(*sidecarURI, *certDir, true, ttls, *crlDir)
		if cfg.Site != nil && cfg.Site.RadiusMachine != nil {
			machine := cfg.Site.RadiusMachine
			if err := machine.Validate(); err != nil {
				logger.Error("invalid machine trust", "err", err)
				return
			}
			eap, site := freeradius.MachineFiles(*certDir, true, ttls, machine, *crlDir)
			for i := range files {
				switch files[i].Name {
				case "mods-enabled/eap":
					files[i].Body = eap
				case "sites-enabled/default":
					files[i].Body = site
				}
			}
			did, err := freeradius.WriteIfChanged(filepath.Join(*certDir, "..", "machine-ca.pem"), 0644, machine.CAPEM)
			if err != nil {
				logger.Error("cannot write machine CA", "err", err)
				return
			}
			othersChanged = did
		}
		for _, f := range files {
			did, err := freeradius.WriteIfChanged(filepath.Join(*out, f.Name), f.Mode, f.Body)
			if err != nil {
				logger.Error("render failed", "err", err)
				return
			}
			othersChanged = othersChanged || did
		}
		logger.Info("rendered", "version", version, "clients", freeradius.RadiusClients(cfg),
			"clients_changed", clientsChanged, "other_files_changed", othersChanged)

		// The modules and the virtual servers are read again on HUP.
		if othersChanged && *hupPid > 0 {
			if err := syscall.Kill(*hupPid, syscall.SIGHUP); err != nil {
				logger.Error("HUP radiusd failed", "pid", *hupPid, "err", err)
			} else {
				logger.Info("radiusd asked to read the modules and virtual servers again", "pid", *hupPid)
			}
		}
		// The clients are not: only a server started again serves them.
		if (clientsChanged || dictionaryChanged) && statErr == nil {
			if *restartCmd == "" {
				logger.Warn("the clients or dictionary changed: restart FreeRADIUS to apply them or configure -restart-cmd",
					"file", clientsPath)
				return
			}
			if err := exec.CommandContext(ctx, "/bin/sh", "-c", *restartCmd).Run(); err != nil {
				logger.Error("could not start FreeRADIUS again: the devices are served with the clients as they were", "cmd", *restartCmd, "err", err)
			} else {
				logger.Info("FreeRADIUS restarted for changed clients or dictionary", "cmd", *restartCmd)
			}
		}
	}
	render()

	if !*watch {
		return
	}
	var lastVersion int64 = -1
	for {
		select {
		case <-time.After(5 * time.Second):
			_, version, err := src.LoadConfig(ctx)
			if err != nil || version == lastVersion {
				continue
			}
			lastVersion = version
			render()
		case <-ctx.Done():
			return
		}
	}
}
