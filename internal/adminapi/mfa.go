package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	qrcode "github.com/skip2/go-qrcode"

	"halocta/internal/brand"
	"halocta/internal/identity"
	"halocta/internal/maildelivery"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/ratelimit"
	"halocta/internal/store"
)

type mfaStore interface {
	MFARevoke(context.Context, string, string, int64) error
	MFAList(context.Context) ([]store.MFAStatus, error)
	MFAInvite(context.Context, store.MFAIdentity, []byte, bool) error
	MFAInviteIdentity(context.Context, []byte) (store.MFAIdentity, error)
	MFABegin(context.Context, store.MFAIdentity, []byte, []byte, string, string) error
	MFAPending(context.Context, []byte) (store.MFAIdentity, string, error)
	MFACancel(context.Context, []byte) error
	MFAConfirm(context.Context, []byte, string) error
	MFAReady(context.Context, []byte) (bool, error)
	MFAAdvance(context.Context) (bool, error)
}

func (s *Server) registerMFA() {
	s.mfaThrottle = ratelimit.NewMemory(ratelimit.Default)
	s.mfaSlots = make(chan struct{}, 8)
	s.mux.HandleFunc("POST /v1/directory-users/profile", s.auth(s.updateADProfile))
	s.mux.HandleFunc("POST /v1/directory-users/email", s.auth(s.directoryEmail))
	s.mux.HandleFunc("POST /v1/directory-users/access", s.auth(s.directoryAccess))
	s.mux.HandleFunc("GET /v1/mfa/brand", s.enrollmentBrand)
	s.mux.HandleFunc("GET /v1/mfa/settings", s.auth(s.manageEnrollmentSettings))
	s.mux.HandleFunc("PUT /v1/mfa/settings", s.auth(s.manageEnrollmentSettings))
	s.mux.HandleFunc("POST /v1/directory-users", s.auth(s.importDirectoryUser))
	s.mux.HandleFunc("GET /v1/mfa/accounts", s.auth(s.mfaList))
	s.mux.HandleFunc("POST /v1/mfa/revoke", s.auth(s.mfaRevoke))
	s.mux.HandleFunc("POST /v1/mfa/invite", s.auth(s.mfaInvite))
	s.mux.HandleFunc("POST /v1/mfa/enroll/{action}", s.mfaEnroll)
}
func mfaHash(value string) []byte { sum := sha256.Sum256([]byte(value)); return sum[:] }
func (s *Server) advanceMFA(w http.ResponseWriter, r *http.Request) bool {
	db, ok := s.Store.(mfaStore)
	if !ok {
		return true
	}
	if err := s.reconcileMFA(r.Context(), db); err != nil {
		writeErr(w, 500, "读取验证器同步状态失败")
		return false
	}
	return true
}
func (s *Server) mfaDB(w http.ResponseWriter) mfaStore {
	w.Header().Set("Cache-Control", "no-store")
	db, ok := s.Store.(mfaStore)
	if !ok {
		writeErr(w, 503, "验证器存储不可用")
		return nil
	}
	return db
}
func (s *Server) mfaList(w http.ResponseWriter, r *http.Request) {
	db := s.mfaDB(w)
	if db == nil {
		return
	}
	list, err := db.MFAList(r.Context())
	if err != nil {
		writeErr(w, 500, "读取绑定状态失败")
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) importDirectoryUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source    string `json:"source"`
		Username  string `json:"username"`
		Principal string `json:"principal"`
	}
	if decode(r, &req) != nil || req.Source == "" || req.Source == "local" || req.Principal == "" {
		writeErr(w, 400, "请选择 AD 身份源和用户")
		return
	}
	login := strings.TrimSpace(req.Username)
	a, _, err := s.mfaIdentify(r.Context(), req.Source, login, nil)
	if err != nil {
		writeErr(w, 400, "无法从指定的 AD 身份源确认此用户")
		return
	}
	if req.Principal != a.Principal {
		writeErr(w, http.StatusConflict, "AD 身份已变更，请重新查找并选择用户")
		return
	}
	db, ok := s.Store.(interface {
		ImportDirectoryUser(context.Context, store.MFAIdentity, string) error
	})
	if !ok {
		writeErr(w, 503, "用户目录不可用")
		return
	}
	if err := db.ImportDirectoryUser(r.Context(), a, login); err != nil {
		writeErr(w, 500, "保存目录用户失败")
		return
	}
	s.audit(r, "directory-user.import", map[string]any{"source": a.Source, "username": a.Username, "principal": a.Principal})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

type mfaInput struct {
	Delivery  string `json:"delivery"`
	Recipient string `json:"recipient"`
	Principal string `json:"principal"`
	Source    string `json:"source"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Invite    string `json:"invite"`
	Session   string `json:"session"`
	OldCode   string `json:"old_code"`
	Phone     string `json:"phone"`
	Code      string `json:"code"`
	Recovery  bool   `json:"recovery"`
}

// Directory email refresh uses the user's SID to guard against a renamed or recycled login.
func (s *Server) directoryEmail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source    string `json:"source"`
		Principal string `json:"principal"`
		Username  string `json:"username"`
		Mode      string `json:"mode"`
		Email     string `json:"email"`
	}
	if decode(r, &in) != nil || in.Source == "" || in.Source == "local" || in.Principal == "" || (in.Mode != "manual" && in.Mode != "ad") {
		writeErr(w, 400, "请选择 AD 用户和邮箱来源")
		return
	}
	db, ok := s.Store.(interface {
		SetDirectoryEmail(context.Context, string, string, string, bool) error
	})
	if !ok {
		writeErr(w, 503, "用户目录不可用")
		return
	}
	email, ok := s.resolveProfileEmail(w, r, in.Source, in.Principal, in.Username, in.Mode, in.Email)
	if !ok {
		return
	}
	if err := db.SetDirectoryEmail(r.Context(), in.Source, in.Principal, email, in.Mode == "manual"); err != nil {
		mapStoreErr(w, err, "directory email")
		return
	}
	s.audit(r, "directory-user.email", map[string]any{"source": in.Source, "principal": in.Principal, "mode": in.Mode})
	s.configChanged(r)
	writeJSON(w, 200, map[string]string{"email": email, "mode": in.Mode})
}

func (s *Server) resolveProfileEmail(w http.ResponseWriter, r *http.Request, source, sid, username, mode, raw string) (string, bool) {
	email := strings.TrimSpace(raw)
	if mode == "ad" {
		cfg, _, err := s.Store.LoadConfig(r.Context())
		if err != nil {
			writeErr(w, 500, "读取身份源失败")
			return "", false
		}
		principal, _, err := resolveDirectoryPrincipal(r.Context(), cfg.IdentitySources, source, username, nil)
		if err != nil || principal.SID != sid {
			writeErr(w, 409, "未能从 AD 核对此用户，已保留原邮箱")
			return "", false
		}
		email = principal.Email
	}
	if email != "" && !maildelivery.Address(email) {
		writeErr(w, 400, "邮箱格式无效，已保留原邮箱")
		return "", false
	}
	return email, true
}

func (s *Server) updateADProfile(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source    string          `json:"source"`
		Principal string          `json:"principal"`
		Username  string          `json:"username"`
		Disabled  *bool           `json:"disabled"`
		ExpiresAt json.RawMessage `json:"expires_at"`
		Mode      string          `json:"mode"`
		Email     string          `json:"email"`
	}
	if decode(r, &in) != nil || in.Source == "" || in.Source == "local" || in.Principal == "" || (in.Mode != "" && in.Mode != "ad" && in.Mode != "manual") {
		writeErr(w, 400, "请选择 AD 用户和有效的邮箱来源")
		return
	}
	var expiry *time.Time
	if in.ExpiresAt != nil && json.Unmarshal(in.ExpiresAt, &expiry) != nil {
		writeErr(w, 400, "无效的到期时间")
		return
	}
	var email *string
	if in.Mode != "" {
		v, ok := s.resolveProfileEmail(w, r, in.Source, in.Principal, in.Username, in.Mode, in.Email)
		if !ok {
			return
		}
		email = &v
	}
	db, ok := s.Store.(interface {
		UpdateADProfile(context.Context, string, string, *bool, *time.Time, bool, *string, bool) error
	})
	if !ok {
		writeErr(w, 503, "用户目录不可用")
		return
	}
	if err := db.UpdateADProfile(r.Context(), in.Source, in.Principal, in.Disabled, expiry, in.ExpiresAt != nil, email, in.Mode == "manual"); mapStoreErr(w, err, "directory profile") {
		return
	}
	change := map[string]any{"principal": in.Principal, "source": in.Source}
	if in.Disabled != nil {
		change["disabled"] = *in.Disabled
	}
	if in.ExpiresAt != nil {
		change["expires_at"] = expiry
	}
	if email != nil {
		change["email_mode"] = in.Mode
	}
	s.audit(r, "directory-user.profile", change)
	s.configChanged(r)
	w.WriteHeader(204)
}

func resolveDirectoryPrincipal(ctx context.Context, sources []model.IdentitySource, source, name string, password *string) (identity.ADPrincipal, []string, error) {
	for _, src := range sources {
		if src.Name != source || src.Type != "ad" {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		principal, groups, result := identity.NewLDAP(src).RoutedAccount(ctx, name, password)
		if result == identity.Unreachable {
			return identity.ADPrincipal{}, nil, errors.New("AD unavailable")
		}
		if result != identity.Granted {
			return identity.ADPrincipal{}, nil, store.ErrMFAState
		}
		return principal, groups, nil
	}
	return identity.ADPrincipal{}, nil, store.ErrMFAState
}

func (s *Server) mfaIdentify(ctx context.Context, source, name string, password *string) (store.MFAIdentity, string, error) {
	return IdentifyDirectoryAccount(ctx, s.Store, source, name, password)
}

// IdentifyDirectoryAccount resolves local and AD credentials and Halocta Auth account restrictions.
func IdentifyDirectoryAccount(ctx context.Context, directory store.ConfigSource, source, name string, password *string) (store.MFAIdentity, string, error) {
	a, secret, _, err := DirectoryAccountGroups(ctx, directory, source, name, password)
	return a, secret, err
}

type DirectoryMemberships struct {
	Mapped   []string
	DirectAD []string
}

// DirectoryAccountGroups returns the identity and groups from the same directory lookup.
func DirectoryAccountGroups(ctx context.Context, directory store.ConfigSource, source, name string, password *string) (store.MFAIdentity, string, DirectoryMemberships, error) {
	var groups DirectoryMemberships
	a := store.MFAIdentity{Source: source, Username: name}
	if name == "" || (password != nil && *password == "") {
		return a, "", DirectoryMemberships{}, store.ErrMFAState
	}
	cfg, _, err := directory.LoadConfig(ctx)
	if err != nil {
		return a, "", DirectoryMemberships{}, err
	}
	var legacy string
	if source == "local" {
		for _, u := range cfg.Users {
			if u.Username == name && !model.AccessBlocked(u.Disabled, u.ExpiresAt) {
				if password != nil && !identity.Verify(u.Hash, *password) {
					return a, "", DirectoryMemberships{}, store.ErrMFAState
				}
				groups.Mapped = u.Groups
				a.Principal = name
				a.DirectoryEmail = u.Email
				legacy = u.MFASecret
				break
			}
		}
	} else {
		principal, mapped, err := resolveDirectoryPrincipal(ctx, cfg.IdentitySources, source, name, password)
		if err != nil {
			return a, "", DirectoryMemberships{}, err
		}
		groups.Mapped = mapped
		groups.DirectAD = principal.MemberOf
		a.Principal = principal.SID
		a.Username = principal.SAM
		if maildelivery.Address(principal.Email) {
			a.DirectoryEmail = principal.Email
		}
	}
	if a.Principal == "" {
		return a, "", DirectoryMemberships{}, store.ErrMFAState
	}
	for _, u := range cfg.DirectoryUsers {
		if u.Source == source && u.Principal == a.Principal && model.AccessBlocked(u.Disabled, u.ExpiresAt) {
			return a, "", DirectoryMemberships{}, store.ErrMFAState
		}
	}
	for _, f := range cfg.ManagedFactors {
		if f.Source == a.Source && f.Principal == a.Principal {
			return a, f.Secret, groups, nil
		}
	}
	return a, legacy, groups, nil
}
func (s *Server) mfaRevoke(w http.ResponseWriter, r *http.Request) {
	db := s.mfaDB(w)
	if db == nil {
		return
	}
	var in struct {
		Source    string `json:"source"`
		Principal string `json:"principal"`
		Revision  *int64 `json:"revision"`
	}
	if decode(r, &in) != nil || in.Source == "" || in.Principal == "" || in.Revision == nil || *in.Revision < 0 {
		writeErr(w, 400, "请选择要吊销的验证器")
		return
	}
	if err := db.MFARevoke(r.Context(), in.Source, in.Principal, *in.Revision); err != nil {
		if errors.Is(err, store.ErrMFAState) {
			writeErr(w, 409, "验证器状态已变更，请刷新用户目录后重试")
			return
		}
		writeErr(w, 500, "吊销验证器失败")
		return
	}
	s.audit(r, "mfa.revoke", map[string]any{"source": in.Source, "principal": in.Principal, "previous_revision": *in.Revision})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) mfaInvite(w http.ResponseWriter, r *http.Request) {
	db := s.mfaDB(w)
	if db == nil {
		return
	}
	var in mfaInput
	if decode(r, &in) != nil {
		writeErr(w, 400, "无效的请求")
		return
	}
	a, _, err := s.mfaIdentify(r.Context(), in.Source, strings.TrimSpace(in.Username), nil)
	if err != nil {
		writeErr(w, 400, "无法从指定的身份源确认此用户")
		return
	}
	if in.Principal != "" && in.Principal != a.Principal {
		writeErr(w, 409, "目录身份已变更，请重新核对账号")
		return
	}
	var settings enrollmentSettings
	switch in.Delivery {
	case "", "assisted", "link":
	case "email":
		settings, err = s.enrollmentSettings(r.Context())
		if err != nil || settings.Mail.Validate() != nil || settings.BaseURL == "" {
			writeErr(w, 400, "请先在邮件与绑定设置中配置 SMTP 和绑定站点地址")
			return
		}
		in.Recipient = strings.TrimSpace(in.Recipient)
		if in.Recipient == "" {
			in.Recipient = a.DirectoryEmail
			if a.Source != "local" {
				reader, ok := s.Store.(interface {
					DirectoryEmail(context.Context, string, string) (string, error)
				})
				if !ok {
					writeErr(w, 503, "用户目录不可用")
					return
				}
				in.Recipient, err = reader.DirectoryEmail(r.Context(), a.Source, a.Principal)
				if err != nil {
					writeErr(w, 500, "读取收件邮箱失败")
					return
				}
			}
		}
		if !maildelivery.Address(in.Recipient) {
			writeErr(w, 400, "请输入有效的收件地址")
			return
		}
	default:
		writeErr(w, 400, "未知绑定方式")
		return
	}
	token := rand.Text()
	if err := db.MFAInvite(r.Context(), a, mfaHash(token), in.Recovery); err != nil {
		if errors.Is(err, store.ErrMFAState) {
			writeErr(w, 409, "已有验证器，请换机或明确选择挂失恢复")
			return
		}
		writeErr(w, 500, "创建邀请失败")
		return
	}
	s.audit(r, "mfa.invite", map[string]any{"source": a.Source, "username": a.Username, "recovery": in.Recovery, "delivery": in.Delivery})
	s.configChanged(r)
	if in.Delivery == "assisted" {
		s.startBinding(w, r, db, a, mfaHash(token), "")
		return
	}
	if in.Delivery == "email" {
		err := settings.sendInvitation(a, token, in.Recipient)
		s.audit(r, "mfa.invitation-email", map[string]any{"source": a.Source, "username": a.Username, "recipient": in.Recipient, "accepted": err == nil})
		if err != nil {
			writeJSON(w, 201, map[string]string{"delivery": "failed", "invite": token})
			return
		}
		writeJSON(w, 201, map[string]string{"delivery": "sent"})
		return
	}
	writeJSON(w, 201, map[string]string{"invite": token})
}
func enrollmentResult(w http.ResponseWriter, ctx context.Context, db mfaStore, digest []byte) {
	ready, err := db.MFAReady(ctx, digest)
	if err != nil {
		mfaFailure(w, err)
		return
	}
	status := "pending"
	if ready {
		status = "ready"
	}
	writeJSON(w, 200, map[string]string{"status": status})
}

func (s *Server) mfaEnroll(w http.ResponseWriter, r *http.Request) {
	db := s.mfaDB(w)
	if db == nil {
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		writeErr(w, 415, "需要 JSON 请求")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var in mfaInput
	if decode(r, &in) != nil {
		writeErr(w, 400, "无效的请求")
		return
	}
	ctx := r.Context()
	select {
	case s.mfaSlots <- struct{}{}:
		defer func() { <-s.mfaSlots }()
	default:
		writeErr(w, 429, "请稍后重试")
		return
	}
	action := r.PathValue("action")
	if action == "status" {
		enrollmentResult(w, ctx, db, mfaHash(in.Session))
		return
	}
	if action == "cancel" {
		if err := db.MFACancel(ctx, mfaHash(in.Session)); err != nil {
			writeErr(w, 500, "取消失败")
			return
		}
		w.WriteHeader(204)
		return
	}
	if action == "confirm" {
		digest := mfaHash(in.Session)
		a, server, err := db.MFAPending(ctx, digest)
		if errors.Is(err, pgx.ErrNoRows) {
			// The confirmation may have committed before a lost HTTP reply.
			enrollmentResult(w, ctx, db, digest)
			return
		}
		if err != nil {
			mfaFailure(w, err)
			return
		}
		secret, err := otp.TwoStepSecret(server, in.Phone)
		if err != nil || !otp.Verify(secret, in.Code, time.Now()) {
			writeErr(w, 400, "手机回填值或当前验证码错误")
			return
		}
		if err := db.MFAConfirm(ctx, mfaHash(in.Session), secret); err != nil {
			mfaFailure(w, err)
			return
		}
		r = r.WithContext(context.WithValue(ctx, userKey, a.Username))
		s.audit(r, "mfa.confirm", map[string]any{"username": a.Username, "source": a.Source})
		s.configChanged(r)
		if !s.advanceMFA(w, r) {
			return
		}
		enrollmentResult(w, ctx, db, digest)
		return
	}
	if action != "begin" {
		http.NotFound(w, r)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.mfaThrottle.Locked(ctx, ip) {
		writeErr(w, 429, "尝试过多，请稍后再试")
		return
	}
	var fromInvite store.MFAIdentity
	var digest []byte
	if in.Invite != "" {
		digest = mfaHash(in.Invite)
		var err error
		fromInvite, err = db.MFAInviteIdentity(ctx, digest)
		if err != nil {
			mfaFailure(w, err)
			return
		}
		in.Source = fromInvite.Source
	}
	a, active, err := s.mfaIdentify(ctx, in.Source, strings.TrimSpace(in.Username), &in.Password)
	if err != nil || (digest != nil && a.Principal != fromInvite.Principal) || (digest == nil && (active == "" || !otp.Verify(active, in.OldCode, time.Now()))) {
		s.mfaThrottle.RecordFailure(ctx, ip)
		writeErr(w, 403, "身份验证失败")
		return
	}
	s.startBinding(w, r, db, a, digest, active)
}
func (s *Server) startBinding(w http.ResponseWriter, r *http.Request, db mfaStore, a store.MFAIdentity, digest []byte, active string) {
	ctx := r.Context()
	server, err := otp.GenerateSecret()
	if err != nil {
		writeErr(w, 500, "无法生成注册材料")
		return
	}
	png, err := qrcode.Encode(otp.TwoStepURI(server, a.Username+"@"+a.Source, brand.Auth), qrcode.Medium, 320)
	if err != nil {
		writeErr(w, 500, "无法生成二维码")
		return
	}
	session := rand.Text()
	if err := db.MFABegin(ctx, a, digest, mfaHash(session), active, server); err != nil {
		mfaFailure(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"session": session, "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), "expires_in": 300})
}
func mfaFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, store.ErrMFAState) {
		writeErr(w, 409, "注册已过期、已使用或已更改")
		return
	}
	writeErr(w, 500, "验证器服务不可用")
}

var _ mfaStore = (*store.PG)(nil)

func mfaUserViews(cfg model.Config) []userView {
	active := map[string]bool{}
	for _, f := range cfg.ManagedFactors {
		if f.Source == "local" {
			active[f.Principal] = f.Secret != ""
		}
	}
	users := make([]userView, len(cfg.Users))
	for i, u := range cfg.Users {
		users[i] = userViewFrom(u)
		if enabled, ok := active[u.Username]; ok {
			users[i].MFAEnabled = enabled
		}
	}
	return users
}

func (s *Server) reconcileMFA(ctx context.Context, db mfaStore) error {
	for range 2 {
		changed, err := db.MFAAdvance(ctx)
		if err != nil {
			return err
		}
		if !changed {
			break
		}
		s.notifyVersion(ctx)
	}
	return nil
}

// Recover a committed transition even if the management process restarted
// before confirming the HTTP request, or there are no enrolled site agents.
func (s *Server) RunMFA(ctx context.Context) {
	db, ok := s.Store.(mfaStore)
	if !ok {
		return
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		if err := s.reconcileMFA(ctx, db); err != nil && ctx.Err() == nil {
			s.Log.Warn("MFA synchronization", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
