// admin-api is the Halocta Auth management plane (docs/design.md section 2.2).
// It serves the REST API over PostgreSQL and is the only writer of the
// configuration: every mutation bumps config_versions, which tacacsd picks
// up within seconds through its version poll.
//
//	HALOCTA_ADMIN='admin:password' go run ./cmd/admin-api -pg-dsn "$DSN"
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	// Embedded IANA time zones: save-time policy validation parses window
	// time zones, and the binary must behave the same in minimal
	// containers (no tzdata) as on the host, or a window that saves fine
	// would be silently skipped by the engine.
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"halocta/internal/adminapi"
	"halocta/internal/cache"
	"halocta/internal/firstboot"
	"halocta/internal/identity"
	"halocta/internal/ratelimit"
	"halocta/internal/session"
	"halocta/internal/store"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "first-run" {
		if err := firstboot.Serve(); err != nil {
			slog.Error("first run", "err", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "https-delivery" || os.Args[1] == "decrypt-backup") {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		pg, err := store.OpenPG(ctx, os.Getenv("HALOCTA_PG_DSN"))
		if err == nil {
			defer pg.Close()
			if os.Args[1] == "decrypt-backup" {
				var file, document []byte
				file, err = io.ReadAll(os.Stdin)
				if err == nil {
					document, err = pg.OpenBackupFile(ctx, file)
				}
				if err == nil {
					_, err = os.Stdout.Write(document)
				}
			} else {
				err = adminapi.HTTPSDelivery(ctx, pg, os.Getenv("HALOCTA_PKI_PASSPHRASE"), os.Stdin, os.Stdout)
			}
		}
		if err != nil {
			slog.Error("local command failed", "command", os.Args[1], "err", err)
			os.Exit(1)
		}
		return
	}
	addr := flag.String("listen", "127.0.0.1:8480", "listen address (edge provides TLS)")
	pgDSN := flag.String("pg-dsn", os.Getenv("HALOCTA_PG_DSN"), "PostgreSQL DSN (required)")
	bootstrap := flag.String("bootstrap-admin", os.Getenv("HALOCTA_ADMIN"),
		`create the first admin in an empty installation, "user:password"`)
	ttl := flag.Duration("session-ttl", 8*time.Hour, "login session lifetime")
	staticDir := flag.String("static", os.Getenv("HALOCTA_STATIC_DIR"), "serve the built UI from this directory (single-port deployment)")
	redisAddr := flag.String("redis-addr", os.Getenv("HALOCTA_REDIS_ADDR"), "Redis address for lockout/session/config-notify")
	redisSentinels := flag.String("redis-sentinels", os.Getenv("HALOCTA_REDIS_SENTINELS"), "comma-separated Sentinel addresses")
	redisMaster := flag.String("redis-master-set", os.Getenv("HALOCTA_REDIS_MASTER_SET"), "Sentinel master set name")
	backupDir := flag.String("backup-dir", os.Getenv("HALOCTA_BACKUP_DIR"),
		"write daily configuration backups into this directory (schedule via settings section \"backup\")")
	pkiPass := flag.String("pki-passphrase", os.Getenv("HALOCTA_PKI_PASSPHRASE"),
		"passphrase encrypting stored CA private keys (AES-GCM); empty stores in the clear (dev only)")
	crlDir := flag.String("inventory-crl-dir", os.Getenv("HALOCTA_INVENTORY_CRL_DIR"), "directory of issuer-signed CRLs for certificate inventory and mandatory HTTPS auto-renewal checks when configured")
	certOutDir := flag.String("cert-out-dir", os.Getenv("HALOCTA_CERT_OUT_DIR"),
		"deploy generated certificates into this directory (e.g. the FreeRADIUS certs volume)")
	reloadCmd := flag.String("service-reload-cmd", os.Getenv("HALOCTA_SERVICE_RELOAD_CMD"),
		"shell command run after a certificate deploy (e.g. to HUP radiusd)")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *pgDSN == "" {
		logger.Error("pg-dsn required: pass -pg-dsn or HALOCTA_PG_DSN")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pg, err := store.OpenPG(ctx, *pgDSN)
	if err != nil {
		logger.Error("postgres", "err", err)
		os.Exit(1)
	}
	defer pg.Close()

	if *bootstrap != "" {
		user, pass, ok := strings.Cut(*bootstrap, ":")
		if !ok || user == "" || pass == "" {
			logger.Error(`bootstrap-admin must be "user:password"`)
			os.Exit(1)
		}
		if len(pass) < 8 {
			logger.Error("bootstrap admin password must be at least 8 characters")
			os.Exit(1)
		}
		hash, err := identity.Hash(pass)
		if err != nil {
			logger.Error("hash bootstrap password", "err", err)
			os.Exit(1)
		}
		// Never overwrites an existing account (docs/design.md section 8.1).
		if err := pg.EnsureInitialAdmin(ctx, user, hash); err != nil {
			logger.Error("ensure admin", "err", err)
			os.Exit(1)
		}
		if _, err := pg.LookupAdmin(ctx, user); err == nil {
			logger.Info("admin account ready", "username", user)
		} else if !errors.Is(err, store.ErrNotFound) {
			logger.Error("admin lookup", "err", err)
			os.Exit(1)
		}
	}

	// Seed the built-in command sets and shell profiles (never overwrites; see store).
	// A database from before identity sources had servers keeps what was
	// stored in the older shape.
	if err := pg.MigrateSourceOverrides(ctx); err != nil {
		logger.Error("migrate site overrides", "err", err)
		os.Exit(1)
	}
	if err := pg.EnsureBuiltinCommandSets(ctx); err != nil {
		logger.Error("ensure builtin command sets", "err", err)
		os.Exit(1)
	}
	if err := pg.EnsureBuiltinTacacsProfiles(ctx); err != nil {
		logger.Error("ensure builtin tacacs profiles", "err", err)
		os.Exit(1)
	}

	api := adminapi.NewServer(pg, *ttl, logger)
	api.NativeRelease = adminapi.NativeRelease{Runtime: os.Getenv("HALOCTA_NATIVE_RUNTIME"), CA: os.Getenv("HALOCTA_MANAGEMENT_CA"), Management: os.Getenv("HALOCTA_PUBLIC_URL")}
	api.SetBrowserOrigin(api.NativeRelease.Management)
	if api.NativeRelease.Runtime != "" {
		digest, err := adminapi.ReleaseDigest(api.NativeRelease.Runtime)
		if err != nil {
			logger.Warn("native software release unavailable", "err", err)
		} else {
			api.SoftwareDigest = digest
		}
	}

	if dsn := os.Getenv("HALOCTA_ACCESS_VIEW_DSN"); dsn != "" {
		reader, openErr := store.OpenPG(ctx, dsn)
		if openErr != nil {
			logger.Warn("optional access data source is unavailable")
		} else {
			defer reader.Close()
			api.ObservedStore = reader
			api.ObservedName = os.Getenv("HALOCTA_ACCESS_VIEW_NAME")
			if api.ObservedName == "" {
				api.ObservedName = "Secondary"
			}
		}
	}
	api.PKIPassphrase = *pkiPass
	api.CertOutDir = *certOutDir
	api.InventoryCRLDir = *crlDir
	api.ReloadCmd = *reloadCmd
	if *backupDir != "" {
		api.StartBackupScheduler(ctx, *backupDir)
		logger.Info("scheduled backups enabled", "dir", *backupDir)
	}
	// The compliance module's work, once an hour; it does nothing while
	// the module is switched off.
	go api.RunMFA(ctx)
	go api.RunHTTPSRenewals(ctx, pg)
	go api.RunCompliance(ctx, time.Minute, time.Hour)
	if err := api.StartOUIScheduler(ctx, os.Getenv("HALOCTA_OUI_PROXY")); err != nil {
		logger.Error("OUI scheduler", "err", err)
		os.Exit(1)
	}
	var rc *cache.Client
	if address := os.Getenv("HALOCTA_REDIS_URL"); address != "" {
		if *redisAddr != "" || *redisSentinels != "" {
			logger.Error("configure only one Redis connection mode")
			os.Exit(1)
		}
		rc, err = cache.FromTLSURL(ctx, address, os.Getenv("HALOCTA_REDIS_CA"))
	} else {
		rc, err = cache.FromFlags(ctx, *redisAddr, *redisSentinels, *redisMaster)
	}
	if err != nil {
		logger.Error("redis", "err", err)
		os.Exit(1)
	} else if rc != nil {
		defer rc.Close()
		api.Notifier = cache.PublishNotifier{C: rc, Channel: cache.NotifyChannel}
		api.Sessions = session.NewRedis(rc, logger)
		api.LoginLimiter = ratelimit.NewRedis(rc, ratelimit.Default)
		api.Limiter = api.LoginLimiter
		logger.Info("redis connected: config notify, session registry, lockout")
	}

	// Without -static, only the API is exposed.
	var handler http.Handler = api.Handler()
	if *staticDir != "" {
		handler = withConsoleUI(handler, *staticDir)
		logger.Info("serving UI from static dir", "dir", *staticDir)
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           adminapi.ResponseHeaders(handler),
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("admin-api starting", "addr", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("admin-api stopped", "err", err)
		os.Exit(1)
	}
}

func withConsoleUI(api http.Handler, dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			api.ServeHTTP(w, r)
			return
		}
		// Only the dedicated guest ingress may handle captive portal URLs.
		// A misconfigured redirect must never display a console sign-in form.
		path := filepath.Clean("/" + r.URL.Path)
		if path == "/portal" || strings.HasPrefix(path, "/portal/") {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "此地址不提供访客登录。请联系网络管理员核对访客入口地址。", http.StatusNotFound)
			return
		}
		if path == "/acceptance" {
			http.NotFound(w, r)
			return
		}
		if st, err := os.Stat(filepath.Join(dir, path)); err != nil || st.IsDir() {
			// An older tab may still request chunks removed by a deployment.
			// Never serve the sign-in HTML for a missing static resource.
			section, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
			if path != "/index.html" && (section == "assets" || section == "third-party" || filepath.Ext(path) != "") {
				w.Header().Set("Cache-Control", "no-store")
				http.NotFound(w, r)
				return
			}
			// Serve the small entry file directly. FileServer would list the
			// directory if index.html were absent during a release switch.
			index, err := os.ReadFile(filepath.Join(dir, "index.html"))
			if err != nil {
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "管理台页面暂时不可用，请稍后刷新。", http.StatusServiceUnavailable)
				return
			}
			// Package builds can have identical mtimes but reference different chunks.
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(index))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".html") {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if r.URL.Path == "/auth.webmanifest" {
			w.Header().Set("Content-Type", "application/manifest+json")
		}
		fs.ServeHTTP(w, r)
	})
}
