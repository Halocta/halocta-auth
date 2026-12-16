package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"time"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/smallstep/pkcs7"
	bolt "go.etcd.io/bbolt"
	"halocta/internal/adminapi"
	"halocta/internal/brand"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/ratelimit"
	"halocta/internal/store"
)

//go:embed web
var assets embed.FS

const base = "/employee/"

type person struct {
	User      string `json:"user"`
	Source    string `json:"source"`
	Principal string `json:"principal"`
}
type session struct {
	person
	Until              time.Time
	Second             bool
	FederationRevision int64
}
type portal struct {
	sso                  *oidcProvider
	origin, ssid, server string
	directory            store.ConfigSource
	ca, signer, anchor   *x509.Certificate
	key, signKey         *rsa.PrivateKey
	db                   *bolt.DB
	state                authState
	history              networkHistory
	cluster              *ssoRuntime
	slots                chan struct{}
	limit                interface {
		Locked(context.Context, string) bool
		RecordFailure(context.Context, string)
	}
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func readPEM(dir, name string) []byte {
	b, e := os.ReadFile(filepath.Join(dir, name))
	if e != nil {
		log.Fatal(e)
	}
	p, _ := pem.Decode(b)
	if p == nil {
		log.Fatalf("invalid PEM %s", name)
	}
	return p.Bytes
}
func cert(dir, name string) *x509.Certificate {
	c, e := x509.ParseCertificate(readPEM(dir, name))
	if e != nil {
		log.Fatal(e)
	}
	return c
}
func key(dir, name string) *rsa.PrivateKey {
	v, e := x509.ParsePKCS8PrivateKey(readPEM(dir, name))
	if e != nil {
		log.Fatal(e)
	}
	k, ok := v.(*rsa.PrivateKey)
	if !ok {
		log.Fatal("RSA key required")
	}
	return k
}
func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "bootstrap-management" {
			log.Fatal("unknown employee-portal command")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if err := bootstrapManagement(ctx, os.Getenv("PORTAL_STATE"), os.Getenv("HALOCTA_BOOTSTRAP_PG_DSN")); err != nil {
			log.Fatal(err)
		}
		return
	}
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES128CBC
	dir := os.Getenv("PORTAL_STATE")
	origin := os.Getenv("PORTAL_ORIGIN")
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		log.Fatal("PORTAL_ORIGIN must be an HTTPS origin")
	}
	p := &portal{origin: origin, ssid: os.Getenv("PORTAL_SSID"), server: os.Getenv("PORTAL_RADIUS_NAME"), slots: make(chan struct{}, 8), limit: ratelimit.NewMemory(ratelimit.Default)}
	if file := os.Getenv("HALOCTA_SSO_NODE_DSN_FILE"); file != "" {
		c, err := openSSORuntime(context.Background(), file)
		if err != nil {
			log.Fatal(err)
		}
		defer c.pool.Close()
		p.cluster = c
		p.limit = c
		p.state.pool = c.pool
		p.directory = c
		if err = ensureClusterKeys(dir); err != nil {
			log.Fatal(err)
		}
	} else if os.Getenv("HALOCTA_SSO_ONLY") == "1" {
		log.Fatal("SSO-only nodes require a dedicated runtime database identity")
	}
	if p.cluster == nil || !p.cluster.only {
		db, e := bolt.Open(filepath.Join(dir, "enrollment.db"), 0600, nil)
		if e != nil {
			log.Fatal(e)
		}
		defer db.Close()
		if e = db.Update(func(tx *bolt.Tx) error { _, err := tx.CreateBucketIfNotExists([]byte("challenges")); return err }); e != nil {
			log.Fatal(e)
		}
		p.ca = cert(dir, "issuer.pem")
		p.key = key(dir, "issuer.key")
		p.anchor = cert(dir, "radius-ca.pem")
		p.signer = cert(dir, "signer.pem")
		p.signKey = key(dir, "signer.key")
		p.db = db
		if p.cluster != nil {
			file := filepath.Join(dir, "ad-directory.dsn")
			if _, err := os.Stat(file); err == nil {
				history, err := openADDirectory(context.Background(), nil, file)
				if err != nil {
					log.Fatal(err)
				}
				defer history.pool.Close()
				p.history = history
			} else if !errors.Is(err, os.ErrNotExist) {
				log.Fatal(err)
			}
		}

		if p.ssid == "" || len(p.ssid) > 32 || p.server == "" {
			log.Fatal("configure SSID and RADIUS server name")
		}

	}
	if p.cluster == nil {
		if dsn := os.Getenv("HALOCTA_PG_DSN"); dsn != "" {
			pg, e := store.OpenPG(context.Background(), dsn)
			if e != nil {
				log.Fatal(e)
			}
			defer pg.Close()
			p.directory = pg
		} else {
			local := store.JSONFile{Path: filepath.Join(dir, "directory.json")}
			p.directory = local
			dsnFile := filepath.Join(dir, "ad-directory.dsn")
			if _, err := os.Stat(dsnFile); !errors.Is(err, os.ErrNotExist) {
				ad, err := openADDirectory(context.Background(), local, dsnFile)
				if err != nil {
					log.Fatal(err)
				}
				defer ad.pool.Close()
				p.directory = ad
			}
		}
		if _, _, e = p.directory.LoadConfig(context.Background()); e != nil {
			log.Fatal(e)
		}
	}
	var registry ssoRegistry
	_, markerErr := os.Stat(filepath.Join(dir, "sso-managed"))
	_, legacyErr := os.Stat(filepath.Join(dir, "sso-clients.json"))
	for _, err := range []error{markerErr, legacyErr} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Fatal(err)
		}
	}
	if p.cluster != nil || markerErr == nil || errors.Is(legacyErr, os.ErrNotExist) {
		registry, _ = p.directory.(ssoRegistry)
		if registry == nil && markerErr == nil {
			log.Fatal("managed SSO requires a database connection")
		}
	}
	if p.sso, e = loadSSO(dir, origin, registry); e != nil {
		log.Fatal(e)
	}
	if p.cluster != nil {
		p.cluster.fingerprint = signingFingerprint(p.sso)
		log.Printf("SSO signing fingerprint %s", p.cluster.fingerprint)
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				p.cluster.ready(context.Background())
			}
		}()
	}
	if p.cluster == nil && registry != nil && errors.Is(markerErr, os.ErrNotExist) {
		marker, err := os.OpenFile(filepath.Join(dir, "sso-managed"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil && !errors.Is(err, os.ErrExist) {
			log.Fatal(err)
		}
		if marker != nil {
			if err = marker.Close(); err != nil {
				log.Fatal(err)
			}
		}
	}
	addr := os.Getenv("PORTAL_LISTEN")
	if addr == "" {
		addr = ":9443"
	}
	handler := p.routes()
	if p.cluster != nil {
		handler = p.cluster.guard(handler)
	}
	s := http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 40 * time.Second}
	if os.Getenv("PORTAL_BEHIND_TLS_PROXY") == "1" {
		log.Fatal(s.ListenAndServe())
	}
	log.Fatal(s.ListenAndServeTLS(os.Getenv("PORTAL_TLS_CERT"), os.Getenv("PORTAL_TLS_KEY")))
}
func (p *portal) routes() http.Handler {
	m := http.NewServeMux()
	if p.sso != nil {
		p.registerSSO(m)
		p.registerSAML(m)
		m.HandleFunc("GET "+adfsPath+"start", p.adfsStart)
		m.HandleFunc("POST "+adfsPath+"callback", p.adfsCallback)
	}
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, base, 302) })
	m.HandleFunc("GET "+base+"qr.png", func(w http.ResponseWriter, r *http.Request) {
		png, e := qrcode.Encode(p.origin+base, qrcode.Medium, 240)
		if e != nil {
			http.Error(w, "二维码生成失败", 500)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(png)
	})
	m.HandleFunc("GET "+base+"api/session", p.status)
	m.HandleFunc("POST "+base+"api/login", p.login)
	m.HandleFunc("POST "+base+"api/logout", p.logout)
	m.HandleFunc("POST "+base+"api/verify", p.verify)
	if p.cluster == nil || !p.cluster.only {
		m.HandleFunc("POST "+base+"api/download/{platform}", p.download)
		m.HandleFunc("GET "+base+"api/home", p.home)
		m.HandleFunc("POST "+base+"api/devices/{id}/{action}", p.changeDevice)
		m.HandleFunc("GET "+base+"issuer.crl", p.crl)
		m.HandleFunc("GET "+base+"scep", p.scep)
		m.HandleFunc("POST "+base+"scep", p.scep)
	}
	m.HandleFunc("GET "+base+"halocta.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		fmt.Fprint(w, brand.Mark)
	})
	m.HandleFunc("GET "+base+"halocta-theme.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		fmt.Fprint(w, brand.ThemeCSS)
	})
	files, _ := fs.Sub(assets, "web")
	m.HandleFunc("GET "+base+"portal.webmanifest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/manifest+json")
		http.ServeFileFS(w, r, files, "portal.webmanifest")
	})
	if p.sso != nil {
		m.HandleFunc("GET /sso/login", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("sso") == "" {
				http.Error(w, "请从要访问的应用发起登录。", http.StatusBadRequest)
				return
			}
			http.ServeFileFS(w, r, files, "index.html")
		})
	}
	m.Handle("GET "+base, http.StripPrefix(base, http.FileServer(http.FS(files))))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		publicHostOnly := r.Header.Get("X-Halocta-Configured-Host") == "1"
		if (publicHostOnly || strings.HasPrefix(r.URL.Path, oidcPath) || strings.HasPrefix(r.URL.Path, legacySAMLPath) || strings.HasPrefix(r.URL.Path, publicSAMLPath) || strings.HasPrefix(r.URL.Path, adfsPath+"saml/")) && p.sso != nil {
			issuer, err := p.sso.activeIssuer(r.Context())
			if err != nil {
				http.Error(w, "SSO 服务配置暂不可用", 503)
				return
			}
			if publicHostOnly && !strings.EqualFold(strings.TrimSuffix(issuer, oidcPath), "https://"+r.Host) {
				http.Error(w, "此域名未配置为 SSO 入口", http.StatusMisdirectedRequest)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), issuerContextKey{}, issuer))
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.Method == "POST" && strings.HasPrefix(r.URL.Path, base+"api/") && r.Header.Get("Origin") != p.origin {
			origin := r.Header.Get("Origin")
			if p.sso == nil || origin != "https://"+r.Host {
				http.Error(w, "请求来源无效", 403)
				return
			}
			issuer, err := p.sso.activeIssuer(r.Context())
			if err != nil || origin+oidcPath != issuer {
				http.Error(w, "请求来源无效", 403)
				return
			}
		}
		limit := int64(128 << 10)
		if r.URL.Path == adfsPath+"saml/acs" {
			limit = 2 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		m.ServeHTTP(w, r)
	})
}
func jout(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (p *portal) who(r *http.Request) (session, bool) {
	c, e := r.Cookie("halocta_employee")
	if e != nil {
		return session{}, false
	}
	var s session
	ok := p.state.get(r.Context(), "session", digest(c.Value), &s)
	if ok && !p.methodAllowed(r.Context(), s.Source, s.FederationRevision) {
		return session{}, false
	}
	return s, ok
}
func (p *portal) status(w http.ResponseWriter, r *http.Request) {
	cfg, _, e := p.directory.LoadConfig(r.Context())
	if e != nil {
		http.Error(w, "用户目录暂不可用", 503)
		return
	}
	sources := []string{}
	for _, src := range cfg.IdentitySources {
		if src.Type == "ad" {
			sources = append(sources, src.Name)
		}
	}
	sources = append(sources, "local")
	f, err := p.federation(r.Context(), false)
	if err != nil {
		http.Error(w, "联合身份源暂不可用", 503)
		return
	}
	fed := ""
	if f.Enabled {
		fed = f.Source
	}
	s, _ := p.who(r)
	jout(w, map[string]any{"user": s.User, "ssid": p.ssid, "sources": sources, "adfs_source": fed, "federated": s.FederationRevision > 0, "second": s.Second, "sso": p.sso != nil, "sso_only": p.cluster != nil && p.cluster.only, "source": s.Source})
}
func cookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: "halocta_employee", Value: value, Path: base, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age}
}
func loginIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if os.Getenv("PORTAL_BEHIND_TLS_PROXY") == "1" {
		if peer := net.ParseIP(r.Header.Get("X-Real-IP")); peer != nil {
			ip = peer.String()
		}
	}
	return ip
}

type pendingLogin struct {
	Revision int64
	Account  person
	Until    time.Time
	Factor   [32]byte
	IP       string
}

func stepCookie(v string, age int) *http.Cookie {
	c := cookie(v, age)
	c.Name = "halocta_employee_step"
	return c
}
func (p *portal) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Source, User, Password, Code string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in) != nil || len(in.User) > 160 || in.User == "" || in.Password == "" {
		http.Error(w, "请输入账号和密码", 400)
		return
	}
	ip := loginIP(r)
	if p.limit.Locked(r.Context(), ip) {
		http.Error(w, "尝试次数过多，请稍后重试", 429)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "服务繁忙", 429)
		return
	}
	if !p.methodAllowed(r.Context(), in.Source, 0) {
		http.Error(w, "请使用 AD FS 登录", 403)
		return
	}
	a, f, e := adminapi.IdentifyDirectoryAccount(r.Context(), p.directory, in.Source, strings.TrimSpace(in.User), &in.Password)
	if e != nil {
		p.limit.RecordFailure(r.Context(), ip)
		http.Error(w, "账号或凭据无效", 401)
		return
	}
	owner := person{a.Username, a.Source, a.Principal}
	if f == model.MFAUnavailable {
		http.Error(w, "验证器尚未就绪，请联系管理员恢复绑定", 403)
		return
	}
	if f != "" && in.Code == "" {
		if !p.beginStep(w, r, owner, f, 0) {
			return
		}
		http.Error(w, "密码已验证，请输入六位验证码", 428)
		return
	}
	if f != "" && !p.verifyCode(r.Context(), f, in.Code) {
		p.limit.RecordFailure(r.Context(), ip)
		http.Error(w, "验证码无效，请使用当前六位数字", 401)
		return
	}
	if p.issueSession(r.Context(), w, owner, f != "", 0) {
		jout(w, map[string]string{"user": owner.User})
	}
}
func (p *portal) verifyCode(ctx context.Context, secret, code string) bool {
	now := time.Now()
	if !otp.Verify(secret, code, now) {
		return false
	}
	if p.cluster == nil {
		return true
	}
	key := digest(secret + "\x00" + strings.TrimSpace(code))
	return p.state.put(ctx, "totp", key, true, now.Add(3*otp.Step*time.Second)) == nil
}
func (p *portal) beginStep(w http.ResponseWriter, r *http.Request, owner person, f string, revision int64) bool {
	raw := token()
	k := sha256.Sum256([]byte(raw))
	if old, e := r.Cookie("halocta_employee_step"); e == nil {
		if _, e = p.state.consume(r.Context(), "mfa", digest(old.Value)); e != nil {
			http.Error(w, "验证服务不可用", 503)
			return false
		}
	}
	v := pendingLogin{revision, owner, time.Now().Add(3 * time.Minute), sha256.Sum256([]byte(f)), loginIP(r)}
	if e := p.state.put(r.Context(), "mfa", k, v, v.Until); e != nil {
		http.Error(w, "验证服务不可用", 503)
		return false
	}
	http.SetCookie(w, stepCookie(raw, 180))
	return true
}
func (p *portal) verify(w http.ResponseWriter, r *http.Request) {
	ip := loginIP(r)
	if p.limit.Locked(r.Context(), ip) {
		http.Error(w, "尝试次数过多，请稍后重试", 429)
		return
	}
	c, e := r.Cookie("halocta_employee_step")
	if e != nil {
		http.Error(w, "验证已过期，请重新输入密码", 410)
		return
	}
	key := sha256.Sum256([]byte(c.Value))
	var v pendingLogin
	ok := p.state.get(r.Context(), "mfa", key, &v)
	if !ok || !p.methodAllowed(r.Context(), v.Account.Source, v.Revision) || v.IP != ip || !v.Until.After(time.Now()) {
		http.Error(w, "验证已过期，请重新输入密码", 410)
		return
	}
	var in struct{ Code string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		http.Error(w, "验证码格式错误", 400)
		return
	}
	a, f, e := adminapi.IdentifyDirectoryAccount(r.Context(), p.directory, v.Account.Source, v.Account.User, nil)
	if e != nil || a.Principal != v.Account.Principal || f == "" || sha256.Sum256([]byte(f)) != v.Factor {
		http.Error(w, "账号状态已变化，请重新登录", 410)
		return
	}
	if !p.verifyCode(r.Context(), f, in.Code) {
		p.limit.RecordFailure(r.Context(), ip)
		if err := p.record(r.Context(), v.Account, "门户验证码校验", "denied"); err != nil {
			log.Print("unable to record verification failure")
		}
		http.Error(w, "验证码无效，请使用当前六位数字", 401)
		return
	}
	ok, e = p.state.consume(r.Context(), "mfa", key)
	if e != nil {
		http.Error(w, "验证服务不可用", 503)
		return
	}
	if !ok || !v.Until.After(time.Now()) {
		http.Error(w, "验证已过期，请重新输入密码", 410)
		return
	}
	http.SetCookie(w, stepCookie("", -1))
	if p.issueSession(r.Context(), w, v.Account, true, v.Revision) {
		jout(w, map[string]string{"user": v.Account.User})
	}
}
func (p *portal) issueSession(ctx context.Context, w http.ResponseWriter, a person, second bool, revision int64) bool {
	label := "员工门户登录"
	if second {
		label = "员工门户登录 · 双重验证"
	}
	if revision > 0 {
		label = "AD FS 联合登录"
		if second {
			label += " · 双重验证"
		}
	}
	if err := p.record(ctx, a, label, "success"); err != nil {
		http.Error(w, "登录记录暂不可用", 503)
		return false
	}
	id := token()
	v := session{a, time.Now().Add(15 * time.Minute), second, revision}
	if err := p.state.put(ctx, "session", digest(id), v, v.Until); err != nil {
		http.Error(w, "会话存储不可用", 503)
		return false
	}
	authCookie := cookie(id, 900)
	authCookie.SameSite = http.SameSiteLaxMode
	http.SetCookie(w, authCookie)
	return true
}
func (p *portal) logout(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie("halocta_employee"); e == nil {
		if _, e := p.state.consume(r.Context(), "session", digest(c.Value)); e != nil {
			http.Error(w, "退出失败，请重试", 503)
			return
		}
	}
	http.SetCookie(w, cookie("", -1))
	w.WriteHeader(204)
}
func (p *portal) active(ctx context.Context, a person) bool {
	v, _, e := adminapi.IdentifyDirectoryAccount(ctx, p.directory, a.Source, a.User, nil)
	return e == nil && v.Principal == a.Principal
}
func (p *portal) download(w http.ResponseWriter, r *http.Request) {
	s, ok := p.who(r)
	if !ok || !p.active(r.Context(), s.person) {
		http.Error(w, "请重新登录", 401)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "服务繁忙", 429)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "参数无效", 400)
		return
	}
	device := deviceRequest{ID: r.PostForm.Get("device"), Name: r.PostForm.Get("name")}
	if device.Name != "" {
		if n, ok := cleanName(device.Name); ok {
			device.Name = n
		} else {
			http.Error(w, "设备名称无效", 400)
			return
		}
	}
	if device.ID != "" {
		err := p.db.View(func(tx *bolt.Tx) error {
			v, e := loadInventory(tx, s.person)
			if e != nil {
				return e
			}
			i := deviceIndex(v, device.ID)
			if i < 0 || v.Devices[i].Revoked != nil || v.Devices[i].Platform != r.PathValue("platform") {
				return errDevice
			}
			return nil
		})
		if err != nil {
			http.Error(w, "设备不可续领，请刷新", 409)
			return
		}
	}
	var data []byte
	var e error
	var ext, media string
	switch r.PathValue("platform") {
	case "apple":
		ext = "mobileconfig"
		media = "application/x-apple-aspen-config"
		data, e = p.apple(s.person, device)
	case "android":
		ext = "eap-config"
		media = "application/eap-config"
		data, e = p.android(s.person, device)
	default:
		http.NotFound(w, r)
		return
	}
	if e != nil {
		log.Print("generate wireless profile: ", e)
		http.Error(w, "配置生成失败", 503)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"Halocta-WiFi.%s\"", ext))
	w.Header().Set("Content-Type", media)
	w.Write(data)
}

var errEnrollment = errors.New("invalid enrollment")
