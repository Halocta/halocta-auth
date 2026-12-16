// Package firstboot serves the installer in a temporary, unprivileged container.
// Its only channels to the installer are stdin (TLS and the one-time token)
// and stdout (one validated application configuration).
package firstboot

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"halocta/internal/cache"
	"halocta/internal/identity"
)

type endpoint struct {
	Mode     string `json:"mode"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	CA       string `json:"ca,omitempty"`
}

type configuration struct {
	Site             string   `json:"site"`
	Description      string   `json:"description"`
	Admin            string   `json:"admin"`
	Hash             string   `json:"hash"`
	Postgres         endpoint `json:"postgres"`
	Redis            endpoint `json:"redis"`
	ManagementOrigin string   `json:"management_origin,omitempty"`
	EmployeeOrigin   string   `json:"employee_origin,omitempty"`
	GuestOrigin      string   `json:"guest_origin,omitempty"`
}

type submission struct {
	configuration
	Password string `json:"password"`
}

type launch struct {
	domainDefaults
	EmployeePort       int  `json:"employee_port"`
	ManagementLocal    bool `json:"management_local"`
	EmployeeLocal      bool `json:"employee_local"`
	RedisExternalOnly  bool `json:"redis_external_only"`
	Retry              bool
	Cert               string
	Key                string
	Token              string
	StorageFingerprint string
}

var siteID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var account = regexp.MustCompile(`^[a-zA-Z0-9._@-]{1,64}$`)
var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// AppendCertsFromPEM ignores non-certificate blocks. Do not persist a pasted
// private key or unrelated data alongside the Redis trust anchors.
var redisCertificates = regexp.MustCompile(`^\s*(?:-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+$`)

func (e *endpoint) tlsConfig() (*tls.Config, error) {
	if e.Mode == "managed" {
		*e = endpoint{Mode: "managed"}
		return nil, nil
	}
	if e.Mode != "external" || e.Host == "" || len(e.Host) > 253 || e.Port < 1 || e.Port > 65535 || e.User == "" || len(e.User) > 128 || e.Password == "" || len(e.Password) > 1024 || strings.ContainsAny(e.User+e.Password, "\x00\r\n") {
		return nil, errors.New("请核对外部服务的地址、端口、账号和密码。")
	}
	if net.ParseIP(e.Host) == nil {
		for _, label := range strings.Split(e.Host, ".") {
			if !dnsLabel.MatchString(label) {
				return nil, errors.New("请输入服务的 DNS 名或 IP 地址。")
			}
		}
	}
	roots := x509.NewCertPool()
	if len(e.CA) > 32768 || !roots.AppendCertsFromPEM([]byte(e.CA)) {
		return nil, errors.New("请提供 PEM 格式的服务 CA 证书。")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: e.Host}, nil
}

type storageError struct{ error }

func (s *submission) validate(ctx context.Context, fingerprint string, redisExternalOnly bool) error {
	s.Description = strings.TrimSpace(s.Description)
	if s.Description == "" || strings.IndexFunc(s.Description, func(r rune) bool { return r < 32 }) >= 0 || !siteID.MatchString(s.Site) || utf8.RuneCountInString(s.Description) > 80 || strings.ContainsAny(s.Description, "\r\n\x00") {
		return errors.New("请核对全局站点标识和名称。")
	}
	if !account.MatchString(s.Admin) || utf8.RuneCountInString(s.Password) < 12 || len(s.Password) > 256 || strings.ContainsRune(s.Password, 0) || strings.TrimSpace(s.Password) == "" {
		return errors.New("请核对管理员账号，密码至少需要 12 个字符。")
	}
	if redisExternalOnly && s.Redis.Mode != "external" {
		return storageError{errors.New("此安装包不包含 Redis，请连接已有的 Redis TLS 服务。")}
	}
	pgTLS, err := s.Postgres.tlsConfig()
	if err != nil {
		return storageError{err}
	}
	redisTLS, err := s.Redis.tlsConfig()
	if err != nil {
		return storageError{err}
	}
	if redisTLS != nil && !redisCertificates.MatchString(s.Redis.CA) {
		return storageError{errors.New("Redis CA 仅接受 PEM 格式的公开证书，请移除私钥或其他内容。")}
	}
	if redisExternalOnly {
		host := strings.ToLower(s.Redis.Host)
		ip := net.ParseIP(host)
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || ip.IsLoopback() || ip.IsUnspecified() {
			return storageError{errors.New("请填写初始化和管理 API 容器都能访问的 Redis 地址，不能使用回环或未指定地址。")}
		}
	}
	if pgTLS != nil {
		pg := s.Postgres
		u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(pg.Host, strconv.Itoa(pg.Port)), User: url.UserPassword(pg.User, pg.Password), Path: "/halocta", RawQuery: "sslmode=verify-full"}
		cfg, err := pgx.ParseConfig(u.String())
		if err != nil {
			return storageError{errors.New("PostgreSQL 连接参数无效。")}
		}
		cfg.TLSConfig = pgTLS
		cfg.Fallbacks = nil
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return storageError{errors.New("无法连接 PostgreSQL，请核对 TLS 证书、写入口和凭据。")}
		}
		defer conn.Close(ctx)
		var ok bool
		err = conn.QueryRow(ctx, `SELECT current_database()='halocta' AND current_setting('server_version_num')::int / 10000=16
			AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'
			AND encode(sha256(convert_to(pg_read_file('/run/secrets/halocta-storage-key'),'UTF8')),'hex')=$1
			AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
			AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('halocta_management','halocta_sso_runtime'))`, fingerprint).Scan(&ok)
		if err != nil || !ok {
			return storageError{errors.New("PostgreSQL 需要独立的空 halocta 库、16.x 可写主库、安装权限及匹配的存储密钥。")}
		}
	}
	if redisTLS != nil {
		r := s.Redis
		client, err := cache.New(ctx, cache.Options{Addr: net.JoinHostPort(r.Host, strconv.Itoa(r.Port)), Username: r.User, Password: r.Password, TLSConfig: redisTLS})
		if err != nil {
			return storageError{errors.New("无法连接 Redis，请核对 TLS 证书、主节点入口和 ACL 账号。")}
		}
		defer client.Close()
		// Verify write access before committing the installation. The probe is
		// unique per deployment, expires by itself and carries no credentials.
		key := "halocta:setup:" + rand.Text()
		created, err := client.SetNX(ctx, key, "1", time.Minute)
		if err != nil || !created {
			return storageError{errors.New("Redis 入口需要允许写入，请检查主节点及 ACL 权限。")}
		}
		if err = client.Del(ctx, key); err != nil {
			return storageError{errors.New("Redis 账号缺少删除权限。")}
		}
	}
	s.Hash, err = identity.Hash(s.Password)
	return err
}

func setupHandler(cfg launch, result chan<- configuration) http.Handler {
	var guard sync.Mutex
	claimed := false
	mux := http.NewServeMux()
	// The first step verifies the installation token without accepting settings.
	// Recheck the same token at commit, including on a retry.
	checkToken := func(w http.ResponseWriter, r *http.Request) bool {
		supplied := sha256.Sum256([]byte(r.Header.Get("X-Setup-Token")))
		required := sha256.Sum256([]byte(cfg.Token))
		if cfg.Token == "" || subtle.ConstantTimeCompare(supplied[:], required[:]) != 1 || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "安装令牌无效，请从部署主机读取 setup.token。"})
			return false
		}
		return true
	}
	mux.HandleFunc("POST /v1/setup/verify", func(w http.ResponseWriter, r *http.Request) {
		if checkToken(w, r) {
			w.WriteHeader(http.StatusNoContent)
		}
	})
	mux.HandleFunc("GET /v1/setup/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		phase := "setup"
		if cfg.Retry {
			phase = "failed"
		}
		_ = json.NewEncoder(w).Encode(struct {
			Phase             string    `json:"phase"`
			ServerTime        time.Time `json:"server_time"`
			VerifyToken       bool      `json:"verify_token"`
			EmployeePort      int       `json:"employee_port,omitempty"`
			ManagementLocal   bool      `json:"management_local,omitempty"`
			EmployeeLocal     bool      `json:"employee_local,omitempty"`
			RedisExternalOnly bool      `json:"redis_external_only"`
			domainDefaults
		}{phase, time.Now().UTC(), true, cfg.EmployeePort, cfg.ManagementLocal, cfg.EmployeeLocal, cfg.RedisExternalOnly, cfg.domainDefaults})
	})
	mux.HandleFunc("POST /v1/setup/apply", func(w http.ResponseWriter, r *http.Request) {
		fail := func(code int, msg string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
		}
		if !checkToken(w, r) {
			return
		}
		if !guard.TryLock() {
			fail(409, "系统正在校验另一份配置。")
			return
		}
		defer guard.Unlock()
		if claimed {
			fail(409, "初始化已提交。")
			return
		}
		if cfg.Retry {
			claimed = true
			w.WriteHeader(202)
			result <- configuration{}
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 96<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var spec submission
		if decoder.Decode(&spec) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			fail(400, "初始化参数格式有误。")
			return
		}
		if err := spec.validateDomains(cfg.domainDefaults); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "field": "domains"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if err := spec.validate(ctx, cfg.StorageFingerprint, cfg.RedisExternalOnly); err != nil {
			var storage storageError
			if errors.As(err, &storage) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "field": "storage"})
			} else {
				fail(422, err.Error())
			}
			return
		}
		claimed = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		fmt.Fprint(w, `{"phase":"applying"}`)
		result <- spec.configuration
	})
	mux.HandleFunc("GET /v1/", http.NotFound)
	fs := http.FileServer(http.Dir("/ui"))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/setup" {
			http.ServeFile(w, r, "/ui/setup.html")
			return
		}
		if filepath.Clean(r.URL.Path) != r.URL.Path || !(strings.HasPrefix(r.URL.Path, "/assets/") || r.URL.Path == "/halocta.svg" || r.URL.Path == "/halocta-theme.css") {
			http.NotFound(w, r)
			return
		}
		fs.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func Serve() error {
	var cfg launch
	if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
		return errors.New("invalid installer input")
	}
	if len(cfg.Token) < 32 || len(cfg.StorageFingerprint) != 64 {
		return errors.New("missing installer credentials")
	}
	if _, err := hex.DecodeString(cfg.StorageFingerprint); err != nil {
		return errors.New("invalid key fingerprint")
	}
	cert, err := tls.X509KeyPair([]byte(cfg.Cert), []byte(cfg.Key))
	if err != nil {
		return errors.New("invalid installer certificate")
	}
	result := make(chan configuration, 1)
	handler := setupHandler(cfg, result)
	server := &http.Server{Addr: ":8443", Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServeTLS("", "") }()
	select {
	case err := <-stopped:
		return err
	case selection := <-result:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(selection)
	}
}
