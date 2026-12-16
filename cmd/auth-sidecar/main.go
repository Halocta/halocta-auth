// auth-sidecar exposes the authentication kernel over HTTP for FreeRADIUS
// rlm_rest (docs/design.md sections 3.2 and 4.6).
//
// Configuration sources, in order of precedence:
//
//	-pg-dsn      PostgreSQL (production path: config + accounting batches)
//	-config-url  the snapshot the node agent keeps on this machine (a site node)
//	-config      JSON file (single-binary setups)
//	none         stub mode from HALOCTA_USERS (demo only)
//
// The same 5-second version poll as tacacsd keeps the snapshot hot. On a
// site node (docs/design-distributed.md) the sidecar reads the snapshot from
// the node agent's local endpoint and records its events on the local queue
// for the agent to forward: it needs neither the database nor the management
// node to authenticate.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	// Embedded IANA time zones: the daemon runs in minimal containers
	// without tzdata, and a time-based policy whose tz cannot load is
	// silently skipped (policy.Skipped), which looks like the policy
	// being enabled but never matching.
	_ "time/tzdata"

	"halocta/internal/acct"
	"halocta/internal/cache"
	"halocta/internal/model"
	"halocta/internal/ratelimit"
	"halocta/internal/rsso"
	"halocta/internal/session"
	"halocta/internal/sidecar"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/store"
	"halocta/internal/users"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8481", "where FreeRADIUS's rlm_rest calls (loopback by design)")
	pgDSN := flag.String("pg-dsn", os.Getenv("HALOCTA_PG_DSN"), "PostgreSQL DSN")
	configURL := flag.String("config-url", os.Getenv("HALOCTA_CONFIG_URL"),
		"URL of this node's configuration snapshot: the node agent's local endpoint (a site node)")
	configPath := flag.String("config", os.Getenv("HALOCTA_CONFIG"), "JSON config file")
	spoolDir := flag.String("spool-dir", os.Getenv("HALOCTA_SPOOL_DIR"),
		"directory of the local event queue; with -config-url the node agent forwards the events")
	node := flag.String("node", "", "node id stamped on events; on a site node it is the name the management node assigned")
	pgWriteDSN := flag.String("pg-write-dsn", os.Getenv("HALOCTA_PG_WRITE_DSN"), "primary DSN for accounting writes; empty = -pg-dsn")
	redisAddr := flag.String("redis-addr", os.Getenv("HALOCTA_REDIS_ADDR"), "Redis address (single node)")
	redisSentinels := flag.String("redis-sentinels", os.Getenv("HALOCTA_REDIS_SENTINELS"), "comma-separated Sentinel addresses")
	redisMaster := flag.String("redis-master-set", os.Getenv("HALOCTA_REDIS_MASTER_SET"), "Sentinel master set name")
	diagListen := flag.String("diag-listen", envOr("HALOCTA_SIDECAR_DIAG", "127.0.0.1:14998"),
		"where the diagnostics endpoint (/stats) listens; empty turns it off")
	papCache := flag.String("pap-cache-ttl", envOr("HALOCTA_RADIUS_PAP_CACHE_TTL", "0s"),
		"cache successful local PAP password checks for up to 5s (0s disables)")
	joinSocket := flag.String("serve-ad-join", "", "serve the local Samba domain member on this Unix socket")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	papCacheTTL, err := time.ParseDuration(*papCache)
	if err != nil || papCacheTTL < 0 || papCacheTTL > 5*time.Second {
		logger.Error("PAP cache TTL must be a duration from 0s to 5s")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *joinSocket != "" {
		if err := sidecar.ServeJoin(ctx, *joinSocket); err != nil {
			logger.Error("AD join point", "err", err)
			os.Exit(1)
		}
		return
	}
	nodeGiven := *node != ""
	if !nodeGiven {
		*node = hostname()
	}

	var src store.ConfigSource
	var wireless sidecar.WirelessLeases
	var grants sidecar.PortalGrants
	var siteSrc *sitenode.Source
	var radiusWriter *acct.Writer[model.RadiusAcctEvent]
	var authLogWriter *acct.Writer[model.AuthEvent]
	var authzWriter *acct.Writer[model.AuthzEvent]
	mgr := &snapshot.Manager{}
	switch {
	case *pgDSN != "":
		pg, err := store.OpenPG(ctx, *pgDSN)
		if err != nil {
			logger.Error("postgres", "err", err)
			os.Exit(1)
		}
		defer pg.Close()
		src = pg
		writePG := pg
		if *pgWriteDSN != "" && *pgWriteDSN != *pgDSN {
			writePG, err = store.OpenPG(ctx, *pgWriteDSN)
			if err != nil {
				logger.Error("postgres (write/acct)", "err", err)
				os.Exit(1)
			}
			defer writePG.Close()
		}
		wireless = writePG
		radiusWriter = acct.NewWriter[model.RadiusAcctEvent](radiusAcctSink{writePG}, *node,
			func(e model.RadiusAcctEvent) model.RadiusAcctEvent { e.Node = *node; return e },
			logger, 0, 0, 0)
		go radiusWriter.Start(ctx)
		authLogWriter = acct.NewWriter[model.AuthEvent](radiusAuthSink{pg: writePG, mgr: mgr}, *node,
			func(e model.AuthEvent) model.AuthEvent { e.Node = *node; return e },
			logger, 0, 0, 0)
		go authLogWriter.Start(ctx)
		authzWriter = acct.NewWriter[model.AuthzEvent](radiusAuthzSink{writePG}, *node, func(e model.AuthzEvent) model.AuthzEvent { e.Node = *node; return e }, logger, 0, 0, 0)
		go authzWriter.Start(ctx)
		logger.Info("using PostgreSQL for configuration and accounting")
	case *configURL != "":
		// A site node: it reads the snapshot the node agent keeps on this
		// machine, and records its events on the local queue for the agent
		// to forward.
		if *spoolDir == "" {
			logger.Error("-config-url needs -spool-dir: a site node keeps its events on the local queue")
			os.Exit(1)
		}
		wireless = sidecar.NodeWirelessLeases(strings.TrimSuffix(*configURL, "/config") + "/wireless-lease")
		grants = sidecar.NodePortalGrants(strings.TrimSuffix(*configURL, "/config") + "/portal-grant")
		siteSrc = sitenode.NewSource(*configURL)
		src = siteSrc
	case *configPath != "":
		src = store.JSONFile{Path: *configPath}
	default:
		logger.Warn("no -pg-dsn or -config, running in stub mode from HALOCTA_USERS (demo only)")
		stub, err := users.StubConfig(os.Getenv("HALOCTA_USERS"))
		if err != nil {
			logger.Error("stub config", "err", err)
			os.Exit(1)
		}
		src = staticSource{cfg: stub}
	}

	reload := func() {
		cfg, version, err := src.LoadConfig(ctx)
		if err != nil {
			logger.Error("config load failed, keeping previous snapshot", "err", err)
			return
		}
		if version == mgr.Get().Version {
			return
		}
		if err := mgr.Load(version, cfg); err != nil {
			logger.Error("snapshot build failed, keeping previous snapshot", "err", err)
			return
		}
		logger.Info("configuration loaded", "version", version,
			"users", len(cfg.Users), "policies", len(cfg.Policies))
	}
	// A site node starts from the snapshot on disk. On a first deployment
	// there is none yet until the node agent has fetched it, so the sidecar
	// waits for that rather than exiting.
	if *configURL != "" {
		if err := sitenode.Wait(ctx, src, logger); err != nil {
			if ctx.Err() != nil {
				os.Exit(0)
			}
			logger.Error("no configuration snapshot arrived", "waited", "5m", "err", err)
			os.Exit(1)
		}
	} else if _, _, err := src.LoadConfig(ctx); err != nil {
		logger.Error("initial config load failed", "err", err)
		os.Exit(1)
	}
	if siteSrc != nil {
		// Events are stamped with the name the management node gave this
		// node, which the first snapshot carries.
		if !nodeGiven && siteSrc.NodeID() != "" {
			*node = siteSrc.NodeID()
		}
		radiusWriter, authLogWriter, authzWriter = startSpoolWriters(ctx, *spoolDir, *node, mgr, logger)
		logger.Info("site node: configuration from the local snapshot, events on the local queue",
			"config_url", *configURL, "spool_dir", *spoolDir)
	}
	reload()

	// How the sidecar learns of a new version. The local snapshot is a
	// loopback request, so a site node asks more often.
	pollEvery := 5 * time.Second
	if *configURL != "" {
		pollEvery = 2 * time.Second
	}
	go func() {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		for {
			select {
			case <-hup:
				logger.Info("SIGHUP received, reloading configuration")
				reload()
			case <-time.After(pollEvery):
				reload()
			case <-ctx.Done():
				return
			}
		}
	}()

	limiter := ratelimit.Limiter(ratelimit.NewMemory(ratelimit.Default))
	sessions := session.Registry(session.Noop{})
	if rc, err := cache.FromFlags(ctx, *redisAddr, *redisSentinels, *redisMaster); err != nil {
		logger.Error("redis", "err", err)
		os.Exit(1)
	} else if rc != nil {
		defer rc.Close()
		limiter = ratelimit.NewRedis(rc, ratelimit.Default)
		sessions = session.NewRedis(rc, logger)
		rc.Watch(ctx, cache.NotifyChannel, logger, func(string) { reload() })
		logger.Info("redis connected: lockout, session registry, config pub/sub")
	}

	var relay *rsso.Relay
	if *configURL != "" && *spoolDir != "" {
		var err error
		relay, err = rsso.Open(*spoolDir, func() []model.AccountingTarget {
			if snap := mgr.Get(); snap != nil && snap.Site != nil {
				if snap.Site.AccountingTargets == nil {
					return []model.AccountingTarget{}
				}
				return snap.Site.AccountingTargets
			}
			return nil
		}, logger)
		if err != nil {
			logger.Error("accounting forwarding unavailable", "err", err)
		} else {
			relayCtx, cancel := context.WithCancel(ctx)
			relay.Run(relayCtx)
			defer func() { cancel(); relay.Close() }()
		}
	}
	stats := sidecar.NewStats()
	deps := sidecar.Deps{Wireless: wireless, PortalGrants: grants, Forward: relay, Snap: mgr, Acct: radiusWriter, Limiter: limiter, Sessions: sessions, AuthLog: authLogWriter, AuthzLog: authzWriter, Log: logger, Stats: stats, PAPCacheTTL: papCacheTTL}
	adSource, adDomain := os.Getenv("HALOCTA_WINBIND_SOURCE"), os.Getenv("HALOCTA_WINBIND_DOMAIN")
	if adSource != "" || adDomain != "" {
		if adSource == "" || adDomain == "" {
			logger.Error("winbind requires both an AD source and a NetBIOS domain")
			os.Exit(1)
		}
		deps.Winbind = &sidecar.Winbind{Source: adSource, Domain: adDomain}
	}
	if path := os.Getenv("HALOCTA_PORTAL_CONFIG"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			logger.Error("portal configuration unavailable", "err", err)
			os.Exit(1)
		}
		var cfg sidecar.PortalConfig
		if err = json.Unmarshal(raw, &cfg); err != nil {
			logger.Error("invalid portal configuration", "err", err)
			os.Exit(1)
		}
		portal, err := sidecar.NewPortal(cfg, deps)
		if err != nil {
			logger.Error("invalid portal configuration", "err", err)
			os.Exit(1)
		}
		deps.Portal = portal
		if siteSrc != nil {
			go runGuestSessionReports(ctx, *configURL, deps.Portal.GuestSessions, 15*time.Second)
		}
		srv := portal.HTTPServer()
		go func() {
			var err error
			if cfg.CertFile != "" {
				err = srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
			} else {
				err = srv.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("guest portal listener stopped", "err", err)
				stop()
			}
		}()
		defer srv.Close()
	}
	httpSrv := &http.Server{Addr: *addr, Handler: sidecar.Handler(deps),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	// Lightweight diagnostics endpoint for the node agent and monitoring.
	if *diagListen != "" {
		go func() {
			debugMux := http.NewServeMux()
			debugMux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				answer := stats.Snapshot(*node, mgr.Get().Version, mgr.Get().Directory.Health())
				portal := model.PortalRuntime{}
				if deps.Portal != nil {
					portal = deps.Portal.Runtime()
				}
				portal.GatewaySupported = true
				answer["portal"] = portal
				if relay != nil {
					answer["accounting_forward"] = relay.Status()
				}
				_ = json.NewEncoder(w).Encode(answer)
			})
			logger.Info("diagnostics endpoint", "addr", *diagListen)
			if err := http.ListenAndServe(*diagListen, debugMux); err != nil {
				logger.Warn("diagnostics endpoint stopped", "err", err)
			}
		}()
	}

	logger.Info("auth-sidecar starting", "addr", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("auth-sidecar stopped", "err", err)
		os.Exit(1)
	}
	// The events still in memory are on the local disk before the process
	// leaves, so a stopping service does not take them with it.
	if radiusWriter != nil {
		sitenode.FlushWriters(logger, radiusWriter, authLogWriter, authzWriter)
	}
	logger.Info("stopped")
}

// radiusAcctSink adapts *store.PG to the generic accounting writer.
type radiusAuthzSink struct{ pg *store.PG }

func (s radiusAuthzSink) Write(ctx context.Context, batch []model.AuthzEvent) error {
	return s.pg.WriteAuthzLog(ctx, batch)
}

type radiusAcctSink struct{ pg *store.PG }

func (s radiusAcctSink) Write(ctx context.Context, batch []model.RadiusAcctEvent) error {
	return s.pg.WriteAcctRadius(ctx, batch)
}

type staticSource struct{ cfg model.Config }

func (s staticSource) LoadConfig(context.Context) (model.Config, int64, error) {
	return s.cfg, 1, nil
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "node"
	}
	return h
}

// envOr reads a setting from the environment, falling back to a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// radiusAuthSink adapts *store.PG for auth event batches.
type radiusAuthSink struct {
	pg  *store.PG
	mgr *snapshot.Manager
}

func (s radiusAuthSink) Write(ctx context.Context, batch []model.AuthEvent) error {
	mirrorAuth(s.mgr, batch)
	return s.pg.WriteAuthLog(ctx, batch)
}
