// tacacsd is the Halocta Auth TACACS+ daemon.
//
// Configuration sources, in order of precedence:
//
//	-pg-dsn   PostgreSQL (production path: config + accounting batches)
//	-config   JSON file (single-binary setups)
//	none      stub mode from HALOCTA_USERS (demo only)
//
// Reloads: SIGHUP forces one; a 5-second version poll picks up changes on
// its own (database version / file mtime). Reload failures keep the
// previous snapshot serving (docs/design.md section 6.3; the poll is the
// M1 stand-in for the Redis pub/sub channel).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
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
	"halocta/internal/server"
	"halocta/internal/session"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/store"
	"halocta/internal/users"
)

func main() {
	addr := flag.String("listen", ":49", "listen address")
	key := flag.String("key", os.Getenv("HALOCTA_KEY"),
		"daemon-wide TACACS+ key, for devices without one of their own: a key every such device shares, kept for existing installations (give devices their own keys and leave it out)")
	configPath := flag.String("config", os.Getenv("HALOCTA_CONFIG"), "JSON config file")
	pgDSN := flag.String("pg-dsn", os.Getenv("HALOCTA_PG_DSN"),
		"PostgreSQL DSN: config source plus accounting writer")
	node := flag.String("node", "", "node id stamped on events; on a site node it is the name the management node assigned")
	pgWriteDSN := flag.String("pg-write-dsn", os.Getenv("HALOCTA_PG_WRITE_DSN"),
		"primary DSN for accounting writes; empty = -pg-dsn (single-node)")
	redisAddr := flag.String("redis-addr", os.Getenv("HALOCTA_REDIS_ADDR"), "Redis address (single node)")
	redisSentinels := flag.String("redis-sentinels", os.Getenv("HALOCTA_REDIS_SENTINELS"), "comma-separated Sentinel addresses")
	redisMaster := flag.String("redis-master-set", os.Getenv("HALOCTA_REDIS_MASTER_SET"), "Sentinel master set name")
	configURL := flag.String("config-url", os.Getenv("HALOCTA_CONFIG_URL"),
		"URL of this node's configuration snapshot: the node agent's local endpoint (a site node)")
	spoolDir := flag.String("spool-dir", os.Getenv("HALOCTA_SPOOL_DIR"),
		"directory of the local event queue; with -config-url the node agent forwards the events")
	diagListen := flag.String("diag-listen", envOr("HALOCTA_DIAG_LISTEN", "127.0.0.1:14999"),
		"where the diagnostics endpoint (/stats) listens; empty turns it off")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// Devices take their keys from the configuration: their own entry's,
	// or that of the range they are in. The daemon-wide -key is not
	// needed, and a site node never has one.
	if *key != "" {
		logger.Warn("-key is a key shared by every device without one of its own: give each device its own key and leave it out",
			"affected", "devices entered without a key, and devices not entered at all")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	nodeGiven := *node != ""
	if !nodeGiven {
		*node = hostname()
	}

	var src store.ConfigSource
	var siteSrc *sitenode.Source
	var authLogWriter *acct.Writer[model.AuthEvent]
	var authzLogWriter *acct.Writer[model.AuthzEvent]
	var acctWriter *acct.Writer[model.AcctEvent]
	mgr := &snapshot.Manager{}
	switch {
	case *pgDSN != "":
		pg, err := store.OpenPG(ctx, *pgDSN)
		if err != nil {
			logger.Error("postgres (read/config)", "err", err)
			os.Exit(1)
		}
		defer pg.Close()
		src = pg
		// Config reads may hit a local replica; accounting writes go to the
		// primary (docs/design.md section 6.3).
		writePG := pg
		if *pgWriteDSN != "" && *pgWriteDSN != *pgDSN {
			writePG, err = store.OpenPG(ctx, *pgWriteDSN)
			if err != nil {
				logger.Error("postgres (write/acct)", "err", err)
				os.Exit(1)
			}
			defer writePG.Close()
			logger.Info("read/write split: config from read DSN, accounting to write DSN")
		}
		// Lazy password-hash migration: a login verified against outdated
		// argon2 parameters re-derives with the current ones and CAS-swaps
		// the stored hash in the background.
		mgr.Rehash = func(user, oldHash, newHash string) {
			rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := writePG.RehashUserPassword(rctx, user, oldHash, newHash); err != nil && err != store.ErrNotFound {
				logger.Warn("password rehash skipped", "user", user, "err", err)
			}
		}
		acctWriter = acct.NewWriter[model.AcctEvent](tacacsAcctSink{writePG}, *node,
			func(e model.AcctEvent) model.AcctEvent { e.Node = *node; return e },
			logger, 0, 0, 0) // defaults from docs §5.2
		go acctWriter.Start(ctx)
		authzWriter := acct.NewWriter[model.AuthzEvent](tacacsAuthzSink{writePG}, *node,
			func(e model.AuthzEvent) model.AuthzEvent { e.Node = *node; return e },
			logger, 0, 0, 0)
		go authzWriter.Start(ctx)
		authzLogWriter = authzWriter
		authWriter := acct.NewWriter[model.AuthEvent](tacacsAuthSink{pg: writePG, mgr: mgr}, *node,
			func(e model.AuthEvent) model.AuthEvent { e.Node = *node; return e },
			logger, 0, 0, 0)
		go authWriter.Start(ctx)
		authLogWriter = authWriter
		logger.Info("using PostgreSQL for configuration and accounting")
	case *configURL != "":
		// A site node (docs/design-distributed.md): it reads the snapshot
		// the node agent keeps on this machine, and records its events on
		// the local queue for the agent to forward. It needs neither the
		// database nor the management node to authenticate.
		if *spoolDir == "" {
			logger.Error("-config-url needs -spool-dir: a site node keeps its events on the local queue")
			os.Exit(1)
		}
		siteSrc = sitenode.NewSource(*configURL)
		src = siteSrc
	case *configPath != "":
		src = store.JSONFile{Path: *configPath}
	default:
		logger.Warn("no -pg-dsn or -config given, running in stub mode from HALOCTA_USERS (demo only)")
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
		snap := mgr.Get()
		logger.Info("configuration loaded",
			"version", version, "users", len(cfg.Users), "devices", len(cfg.Devices),
			"policies", len(cfg.Policies), "policy_warnings", snap.Policies.Skipped)
	}
	// A site node starts from the snapshot on disk. On a first deployment
	// there is none yet until the node agent has fetched it, so it waits
	// for that rather than exiting; anything else fails at once as before.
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
		acctWriter, authzLogWriter, authLogWriter = startSpoolWriters(ctx, *spoolDir, *node, mgr, logger)
		logger.Info("site node: configuration from the local snapshot, events on the local queue",
			"config_url", *configURL, "spool_dir", *spoolDir,
			"keys", "each device's own, from the snapshot")
	}
	reload()

	// How the daemon learns of a new version. The local snapshot is a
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
		// Fast path of the dual-channel config update; the 5s poll below
		// stays as the fallback (docs/design.md section 7.2).
		rc.Watch(ctx, cache.NotifyChannel, logger, func(string) { reload() })
		logger.Info("redis connected: lockout, session registry, config pub/sub")
	}

	srv := server.New(*addr, *key, mgr, acctWriter, logger)
	srv.Node = *node
	srv.RequireKey = *configURL != ""
	srv.SetSessions(sessions)
	srv.AuthzLog = authzLogWriter

	// Lightweight diagnostics endpoint for monitoring.
	if *diagListen != "" {
		go func() {
			debugMux := http.NewServeMux()
			debugMux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(srv.StatsSnapshot())
			})
			logger.Info("diagnostics endpoint", "addr", *diagListen)
			if err := http.ListenAndServe(*diagListen, debugMux); err != nil {
				logger.Warn("diagnostics endpoint stopped", "err", err)
			}
		}()
	}
	srv.Limiter = limiter
	srv.Sessions = sessions
	srv.AuthLog = authLogWriter
	logger.Info("tacacsd starting", "addr", *addr)
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Error("tacacsd stopped", "err", err)
		os.Exit(1)
	}
	// A termination signal closes the listener: Serve returns, and the
	// events still in memory are flushed before the process leaves.
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	serveErr := srv.Serve(ln)
	if ctx.Err() == nil {
		logger.Error("tacacsd stopped", "err", serveErr)
		os.Exit(1)
	}
	logger.Info("stopped: flushing the events still in memory")
	sitenode.FlushWriters(logger, authLogWriter, authzLogWriter, acctWriter)
	logger.Info("flushed")
}

// envOr reads a setting from the environment, falling back to a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "node"
	}
	return h
}

// staticSource serves one fixed configuration.
type staticSource struct{ cfg model.Config }

func (s staticSource) LoadConfig(context.Context) (model.Config, int64, error) {
	return s.cfg, 1, nil
}

// tacacsAcctSink adapts *store.PG to the generic accounting writer.
type tacacsAcctSink struct{ pg *store.PG }

func (s tacacsAcctSink) Write(ctx context.Context, batch []model.AcctEvent) error {
	return s.pg.WriteAcct(ctx, batch)
}

// tacacsAuthzSink adapts *store.PG for authorization decision batches.
type tacacsAuthzSink struct{ pg *store.PG }

func (s tacacsAuthzSink) Write(ctx context.Context, batch []model.AuthzEvent) error {
	return s.pg.WriteAuthzLog(ctx, batch)
}

// tacacsAuthSink adapts *store.PG for auth event batches and mirrors
// every event to the configured syslog collectors (best effort).
type tacacsAuthSink struct {
	pg  *store.PG
	mgr *snapshot.Manager
}

func (s tacacsAuthSink) Write(ctx context.Context, batch []model.AuthEvent) error {
	mirrorAuth(s.mgr, batch)
	return s.pg.WriteAuthLog(ctx, batch)
}

// mirrorAuth sends authentication events to the configured syslog
// collectors, best effort: a site keeps its own security monitoring even
// while cut off from the management node.
func mirrorAuth(mgr *snapshot.Manager, batch []model.AuthEvent) {
	fwd := mgr.Get().Syslog
	if fwd == nil {
		return
	}
	for _, e := range batch {
		sev := "notice"
		if e.Result != "success" {
			sev = "warning"
		}
		fwd.Forward(sev, "halocta-tacacs",
			fmt.Sprintf("auth protocol=tacacs user=%s nas=%s port=%s method=%s result=%s reason=%s",
				e.Username, e.NASIP, e.Port, e.Method, e.Result, e.Reason))
	}
}
