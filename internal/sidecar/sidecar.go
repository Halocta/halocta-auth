// Package sidecar exposes the authentication kernel over HTTP for
// FreeRADIUS rlm_rest (docs/design.md section 4.6): authentication with
// policy-driven reply attributes, and accounting collected into the batched
// RADIUS writer. The HTTP status carries the verdict (200 accept, 403
// reject) because that is what rlm_rest maps to Accept/Reject without
// response-body parsing.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"halocta/internal/acct"
	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/mschap"
	"halocta/internal/otp"
	"halocta/internal/policy"
	"halocta/internal/ratelimit"
	"halocta/internal/rsso"
	"halocta/internal/session"
	"halocta/internal/snapshot"
)

// flexInt accepts JSON numbers and numeric strings: rlm_rest expands every
// %{} as a string, so octet counters arrive quoted.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return err
	}
	*f = flexInt(v)
	return nil
}

// Deps wires the kernel pieces the sidecar serves.
type Deps struct {
	Wireless        WirelessLeases
	PortalGrants    PortalGrants
	Forward         *rsso.Relay
	requestEndpoint *model.RadiusEndpointInfo // set on the per-request copy in authenticate
	Winbind         *Winbind
	Portal          *Portal
	Snap            *snapshot.Manager
	Acct            *acct.Writer[model.RadiusAcctEvent] // nil drops accounting
	// Limiter gates repeated failed logins (docs/design.md section 8.2).
	Limiter  ratelimit.Limiter
	Sessions session.Registry
	// AuthLog records authentication outcomes; nil disables.
	AuthLog  *acct.Writer[model.AuthEvent]
	AuthzLog *acct.Writer[model.AuthzEvent]
	// Stats counts what was answered, for the diagnostics endpoint. One
	// is kept whether or not it is given.
	Stats       *Stats
	Log         *slog.Logger
	PAPCacheTTL time.Duration
	challenges  *challenges
	papCache    *papCache
	logins      *recentLogins
}

func (d Deps) logAuth(nas, port, username, method, result, reason string) {
	d.logAuthBy("", nas, port, username, method, result, reason)
}

// logAuthBy is logAuth naming the identity source that decided.
func (d Deps) logAuthBy(source, nas, port, username, method, result, reason string) {
	if d.AuthLog == nil {
		return
	}
	if strings.HasPrefix(method, "portal") && (d.requestEndpoint == nil || d.requestEndpoint.AccessPolicy == "") {
		var info model.RadiusEndpointInfo
		if d.requestEndpoint != nil {
			info = *d.requestEndpoint
		}
		info = portalEndpoint(info)
		d.requestEndpoint = &info
	}
	// NAS address/port go into every record so the authentication log
	// can show which device sent the attempt.
	d.AuthLog.Record(model.AuthEvent{
		Time: time.Now(), Protocol: "radius", Username: username, Endpoint: d.requestEndpoint,
		NASIP: nas, Port: port, Method: method, Result: result, Reason: reason, Source: source,
	})
}

func (d Deps) locked(username string) bool {
	return d.Limiter != nil && d.Limiter.Locked(context.Background(), username)
}

func (d Deps) noteFailure(username string) {
	if d.Limiter != nil {
		d.Limiter.RecordFailure(context.Background(), username)
	}
}

// mschapv2Request carries MS-CHAPv2 material as hex. Response is the raw
// 50-byte MS-CHAP2-Response value (ident, flags, peer challenge 16,
// reserved 8, NT response 24); the sidecar slices the offsets so callers
// do not have to.
type mschapv2Request struct {
	Ident             int    `json:"ident"`
	RawResponse       string `json:"response"`       // hex, 50 bytes
	AuthenticatorChal string `json:"auth_challenge"` // hex, 16 bytes
	// Legacy fields for callers that already split the response.
	NTResponse    string `json:"nt_response"`
	PeerChallenge string `json:"peer_challenge"`
}

func (m *mschapv2Request) parse() (ident byte, ntResponse, peerChallenge []byte, err error) {
	if m.RawResponse != "" {
		raw, e := hex.DecodeString(m.RawResponse)
		if e != nil || len(raw) != 50 {
			return 0, nil, nil, fmt.Errorf("bad mschap response")
		}
		return raw[0], raw[26:50], raw[2:18], nil
	}
	nt, e1 := hex.DecodeString(m.NTResponse)
	peer, e2 := hex.DecodeString(m.PeerChallenge)
	if e1 != nil || e2 != nil || len(nt) != 24 || len(peer) != 16 {
		return 0, nil, nil, fmt.Errorf("bad mschap fields")
	}
	return byte(m.Ident), nt, peer, nil
}

type endpointAVPs struct {
	PortIDHex    string `json:"port_id_hex"`
	ConnectHex   string `json:"connect_hex"`
	ASAClient    string `json:"asa_client"`
	ASASession   string `json:"asa_session"`
	HuaweiAuth   string `json:"huawei_auth"`
	ArubaSSIDHex string `json:"aruba_ssid_hex"`
	TunnelType   string `json:"tunnel_type"`
	ControllerIP string `json:"controller_ip"`
	CalledHex    string `json:"called_hex"`
	PortType     string `json:"port_type"`
	SSIDHex      string `json:"ssid_hex"`
	APHex        string `json:"ap_hex"`
	TypeHex      string `json:"type_hex"`
	StationHex   string `json:"station_hex"`
}

type authRequest struct {
	NASIdentifierHex string `json:"nas_identifier_hex"`
	MachineContext   string `json:"machine_context"`
	DNSHex           string `json:"dns_hex"`
	AuditID          string `json:"audit_id"`
	endpointAVPs
	SessionHex    string  `json:"session_hex"`
	Service       string  `json:"service"`
	NASIP         string  `json:"nas_ip"`
	NASIdentifier string  `json:"nas_identifier"`
	NASPort       string  `json:"nas_port"`
	Username      string  `json:"username"`
	Method        string  `json:"method"` // pap | mschapv2; eap-tls only on the local certificate endpoint
	Password      string  `json:"password,omitempty"`
	UsernameHex   *string `json:"username_hex,omitempty"`
	PasswordHex   *string `json:"password_hex,omitempty"`
	State         string  `json:"state,omitempty"`
	SenderIP      string  `json:"sender_ip,omitempty"`
	papChallenge  bool
	peap          bool
	MSCHAPv2      *mschapv2Request  `json:"mschapv2,omitempty"`
	Attrs         map[string]string `json:"attrs,omitempty"`
}

// authResponse is the accept body: rlm_rest parses every top-level key as
// a FreeRADIUS attribute name (verified against freeradius-server 3.2.7),
// so reply attributes are flattened into the object root. Rejects carry a
// plain error object; nothing there parses as an attribute, which is fine.
type authResponse map[string]any

type acctRequest struct {
	Service          string  `json:"service"`
	UsernameHex      *string `json:"username_hex"`
	SessionHex       *string `json:"session_hex"`
	NASIdentifierHex *string `json:"nas_identifier_hex"`
	CUIHex           string  `json:"cui_hex"`
	ClassHex         string  `json:"class_hex"`
	ProxyHex         string  `json:"proxy_hex"`
	EventTime        flexInt `json:"event_time"`
	Delay            flexInt `json:"delay"`
	endpointAVPs
	AuditID       string            `json:"audit_id"`
	SenderIP      string            `json:"sender_ip"`
	NASIP         string            `json:"nas_ip"`
	NASPort       string            `json:"nas_port"`
	NASIdentifier string            `json:"nas_identifier"`
	Username      string            `json:"username"`
	SessionID     string            `json:"session_id"`
	Status        string            `json:"status"` // Start | Stop | Interim-Update
	FramedIP      string            `json:"framed_ip,omitempty"`
	SessionTime   flexInt           `json:"session_time,omitempty"`
	InputOctets   flexInt           `json:"input_octets,omitempty"`
	OutputOctets  flexInt           `json:"output_octets,omitempty"`
	Attrs         map[string]string `json:"attrs,omitempty"`
}

// Handler builds the sidecar HTTP handler.
func Handler(d Deps) http.Handler {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Stats == nil {
		d.Stats = NewStats()
	}
	if d.Portal != nil {
		d.logins = d.Portal.deps.logins
	}
	if d.logins == nil {
		d.logins = newRecentLogins()
	}
	d.challenges = &challenges{items: make(map[string]challenge)}
	if d.PAPCacheTTL > 0 {
		cache, err := newPAPCache(d.PAPCacheTTL)
		if err != nil {
			d.Log.Warn("could not initialize RADIUS PAP cache", "err", err)
		}
		d.papCache = cache
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"config_version": d.Snap.Get().Version})
	})
	serveAuth := func(w http.ResponseWriter, r *http.Request) {
		certificate := r.URL.Path == "/v1/auth/eap-tls"
		ttlsPAP := r.URL.Path == "/v1/auth/ttls-pap"
		reqPEAP := r.URL.Path == "/v1/auth/peap-mschapv2"
		if certificate || ttlsPAP || reqPEAP {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		var req authRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, authResponse{"error": "bad json"})
			return
		}
		for field, encoded := range map[*string]*string{&req.Username: req.UsernameHex, &req.Password: req.PasswordHex} {
			if encoded != nil {
				value, err := hex.DecodeString(*encoded)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, authResponse{"error": "invalid authentication encoding"})
					return
				}
				*field = string(value)
			}
		}
		if certificate {
			req.Method = "eap-tls"
			cn, err := hex.DecodeString(req.Username)
			req.Username = ""
			if err == nil && utf8.Valid(cn) && !strings.ContainsRune(string(cn), 0) {
				req.Username = string(cn)
			}
			if req.MachineContext != "" {
				req.Method = "ad-machine-tls"
				req.Username = radiusText(req.DNSHex)
			}
		} else if req.Method == "ad-machine-tls" {
			w.WriteHeader(http.StatusForbidden)
			return
		} else if reqPEAP {
			req.Method, req.peap = "mschapv2", true
		} else if ttlsPAP {
			req.Method = "ttls-pap"
		} else if req.Method == "eap-tls" || req.Method == "ttls-pap" {
			writeJSON(w, http.StatusForbidden, authResponse{"error": "unsupported method"})
			return
		}
		if r.URL.Path == "/v1/auth/pap" {
			req.Method, req.papChallenge = "pap", true
		}
		code, resp := authenticate(r.Context(), d, req)
		decision := "reject"
		d.Stats.AuthTotal.Add(1)
		if code == http.StatusOK && resp["State"] != nil {
			decision = "challenge"
			d.Stats.AuthChallenge.Add(1)
		} else if code == http.StatusOK {
			decision = "accept"
			d.Stats.AuthAccept.Add(1)
		} else {
			d.Stats.AuthReject.Add(1)
		}
		d.Log.Info("radius auth", "user", req.Username, "nas", req.NASIP,
			"method", req.Method, "decision", decision)
		writeJSON(w, code, resp)
	}
	mux.HandleFunc("POST /v1/auth", serveAuth)
	mux.HandleFunc("POST /v1/auth/pap", serveAuth)
	mux.HandleFunc("POST /v1/auth/eap-tls", serveAuth)
	mux.HandleFunc("POST /v1/auth/ttls-pap", serveAuth)
	mux.HandleFunc("POST /v1/auth/peap-mschapv2", serveAuth)
	mux.HandleFunc("POST /v1/acct", func(w http.ResponseWriter, r *http.Request) {
		var req acctRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if d.Snap.Get().RadiusBlocked(req.SenderIP) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		for raw, dst := range map[*string]*string{req.UsernameHex: &req.Username, req.SessionHex: &req.SessionID, req.NASIdentifierHex: &req.NASIdentifier} {
			if raw != nil {
				value, err := hex.DecodeString(*raw)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				*dst = string(value)
			}
		}
		if d.Forward != nil && d.Snap.Get().RadiusSecretFor(req.SenderIP) != "" {
			group, groupErr := hex.DecodeString(req.ClassHex)
			station, stationErr := hex.DecodeString(req.StationHex)
			proxy, proxyErr := hex.DecodeString(req.ProxyHex)
			if groupErr == nil && stationErr == nil && proxyErr == nil && string(proxy) != rsso.Marker {
				at := int64(req.EventTime)
				if at == 0 {
					at = time.Now().Unix() - int64(max(0, req.Delay))
				}
				event := rsso.Event{Sender: req.SenderIP, NAS: req.NASIP, ID: req.SessionID, User: req.Username, IP: req.FramedIP, Station: string(station), Group: group, Status: normalizeStatus(req.Status), At: at, Seconds: uint32(max(0, req.SessionTime))}
				if err := d.Forward.Record(event); err != nil {
					d.Log.Error("cannot persist accounting forwarding event", "err", err)
				}
			}
		}
		var endpoint *model.RadiusEndpointInfo
		if req.endpointAVPs != (endpointAVPs{}) || req.Service != "" || req.NASIdentifier != "" {
			endpoint = endpointInfo(authRequest{endpointAVPs: req.endpointAVPs, SenderIP: req.SenderIP, Service: req.Service, NASIdentifier: req.NASIdentifier}, d.Snap.Get())
		}
		endpoint = d.logins.account(req, endpoint, time.Now())
		if endpoint != nil {
			endpoint.Observation = "accounting"
		}
		if token, ok := strings.CutPrefix(radiusText(req.CUIHex), "halocta-wifi:"); ok && len(token) == 36 && normalizeStatus(req.Status) == "stop" && d.Wireless != nil && endpoint != nil && endpoint.MAC != "" && d.Snap.Get().RadiusSecretFor(req.SenderIP) != "" {
			if _, err := d.Wireless.WirelessLease(r.Context(), model.WirelessLeaseRequest{MAC: endpoint.MAC, Token: token}); err != nil {
				d.Log.Warn("wireless quota release deferred until lease expiry", "err", err)
			}
		}
		if d.Portal != nil && normalizeStatus(req.Status) == "stop" {
			d.Portal.stop(req.SenderIP, req.SessionID, req.AuditID)
		}
		if d.Sessions != nil {
			status := normalizeStatus(req.Status)
			switch status {
			case "start":
				d.Sessions.Start(r.Context(), session.Entry{
					Protocol: "radius", ID: req.SessionID, Username: req.Username,
					NAS: req.NASIP, Port: req.NASPort, Endpoint: endpoint, FramedIP: req.FramedIP,
				})
			case "stop":
				d.Sessions.Stop(r.Context(), "radius", req.SessionID)
			}
		}
		d.Stats.AcctTotal.Add(1)
		if d.Acct != nil {
			if req.NASPort != "" {
				if req.Attrs == nil {
					req.Attrs = map[string]string{}
				}
				req.Attrs["NAS-Port"] = req.NASPort
			}
			d.Acct.Record(model.RadiusAcctEvent{
				Endpoint:      endpoint,
				Time:          time.Now(),
				NASIP:         req.NASIP,
				NASIdentifier: req.NASIdentifier,
				Username:      req.Username,
				SessionID:     req.SessionID,
				Status:        normalizeStatus(req.Status),
				FramedIP:      req.FramedIP,
				SessionTime:   int64(req.SessionTime),
				InputOctets:   int64(req.InputOctets),
				OutputOctets:  int64(req.OutputOctets),
				Attrs:         req.Attrs,
			})
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// authenticate runs the shared pipeline: credential check, then policy.
// The accept body is a flat map of FreeRADIUS attribute names to values,
// which rlm_rest maps straight into the reply.
func authenticate(ctx context.Context, d Deps, req authRequest) (int, authResponse) {
	snap := d.Snap.Get()
	d.requestEndpoint = endpointInfo(req, snap)
	reject := func(reason string) (int, authResponse) {
		return http.StatusForbidden, authResponse{"error": reason}
	}

	sender := req.SenderIP
	if sender == "" {
		sender = req.ControllerIP
	} // Older EAP bridges already supply the outer packet source here.
	if snap.RadiusBlocked(sender) {
		d.logAuth(sender, req.NASPort, req.Username, req.Method, "denied", "RADIUS disabled for this address")
		return reject("RADIUS disabled for this address")
	}

	// 1. Credential verification per method.
	var user model.User
	var endpointGroups []string
	var accountSID string
	// userLoc is the user's time zone for time ranges set to it; the
	// password path takes it from the directory result, the others from
	// the snapshot below.
	var userLoc *time.Location
	var mschapIdent byte
	var mschapSuccess string
	source := "" // the identity source that resolved the user
	multi := snap.Site != nil && len(snap.Site.RadiusDomains) > 0
	localUser, hasLocal := snap.Users.Lookup(req.Username)
	useLocal := multi && hasLocal && !strings.ContainsAny(req.Username, "@\\") && snap.Directory.LocalAccountAllowed()
	var route model.RadiusDomain
	var wireName string
	var matched bool
	if multi && !useLocal {
		route, wireName, matched = model.RouteRadiusName(snap.Site.RadiusDomains, req.Username)
	}
	routeFailure := func(outcome identity.Outcome, reason string) (int, authResponse) {
		result := "invalid"
		if !matched {
			reason = "unknown or missing AD domain"
		} else if outcome == identity.Unreachable {
			result = "error"
		} else {
			d.noteFailure(req.Username)
		}
		d.logAuthBy(route.Source, req.NASIP, req.NASPort, req.Username, req.Method, result, reason)
		return reject(reason)
	}
	switch req.Method {
	case "pap", "ttls-pap":
		if req.Method == "ttls-pap" && (snap.Site == nil || !snap.Site.RadiusTTLSPAP) {
			return reject("TTLS/PAP disabled at this site")
		}
		if req.Method == "pap" && req.State == "" && snapshot.IsMAC(req.Username) {
			req.Method = "mab"
		}
		if req.papChallenge && req.Method == "mab" && snap.Portal != nil && snap.Portal.Enabled {
			if dev, _, ok := snap.DeviceByIP(req.SenderIP); ok && slices.Contains(dev.Groups, snap.Portal.DeviceGroup) {
				if d.Portal == nil {
					return reject("portal listener unavailable")
				}
				return d.Portal.radius(ctx, req, dev)
			}
		}
		if d.locked(req.Username) {
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "locked", "")
			return reject("locked")
		}
		if req.State != "" {
			verified, valid := d.challenges.consume(req.State, req.binding(d.requestEndpoint), snap, time.Now())
			if !req.papChallenge || !valid {
				d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "mfa_fail", "invalid or expired challenge")
				return reject("invalid or expired challenge")
			}
			if model.AccessBlocked(false, verified.ExpiresAt) || verified.MFASecret == "" || !otp.Verify(verified.MFASecret, req.Password, time.Now()) {
				d.noteFailure(req.Username)
				d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "mfa_fail", "invalid OTP")
				return reject("invalid OTP")
			}
			accountSID = verified.SID
			user = model.User{ExpiresAt: verified.ExpiresAt, Username: verified.Username, Groups: verified.Groups, MFASecret: verified.MFASecret}
			source, userLoc = verified.Source, verified.Loc
			break
		}
		// MAB: a MAC-shaped identity is an endpoint lookup, not a password
		// check — identity-only auth by design (printers, cameras, IoT).
		if req.Method == "mab" {
			if ep, ok := snap.Directory.LookupEndpoint(req.Username); ok && ep.Enabled {
				// Keep legacy MAB rules that use user_groups working. Only the
				// enabled endpoint record supplies the new endpoint condition.
				user = model.User{Username: ep.MAC, Groups: ep.Groups}
				endpointGroups = ep.Groups
				break
			}
			d.noteFailure(req.Username)
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "终端未注册")
			return reject("invalid endpoint")
		}
		if multi {
			if useLocal {
				if !snap.Users.VerifyPassword(req.Username, req.Password) {
					d.noteFailure(req.Username)
					d.logAuthBy("local", req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "invalid credentials")
					return reject("invalid credentials")
				}
				user, source = localUser, "local"
			} else {
				if !matched {
					return routeFailure(identity.Denied, "")
				}
				res, outcome := snap.Directory.RoutedAD(ctx, route.Source, wireName, &req.Password)
				if outcome != identity.Granted {
					return routeFailure(outcome, domainLookupReason(outcome))
				}
				accountSID = res.SID
				user, userLoc, source = model.User{ExpiresAt: res.ExpiresAt, Username: res.Username, Groups: res.Groups, MFASecret: res.MFASecret}, res.Loc, res.Source
			}
			break
		}
		res, verdict := d.papCache.check(ctx, snap, req.Username, req.Password)
		if verdict != snapshot.VerdictGranted {
			if verdict == snapshot.VerdictUnverifiable {
				// Nothing was checked: not the user's failure (see
				// snapshot.VerdictUnverifiable).
				d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "error", "no identity source could be asked")
			} else {
				d.noteFailure(req.Username)
				reason := ""
				if res.Source != "" {
					reason = "identity source rejected credentials"
				}
				d.logAuthBy(res.Source, req.NASIP, req.NASPort, req.Username, req.Method, "invalid", reason)
			}
			return reject("invalid credentials")
		}
		accountSID = res.SID
		user, userLoc, source = model.User{ExpiresAt: res.ExpiresAt, Username: req.Username, Groups: res.Groups, MFASecret: res.MFASecret}, res.Loc, res.Source
	case "mschapv2":
		// Every refusal is in the log, as every one by PAP is: a failed
		// login is news whoever sends it, and by whatever method.
		if d.locked(req.Username) {
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "locked", "")
			return reject("locked")
		}
		if req.MSCHAPv2 == nil {
			return reject("missing MS-CHAPv2 response")
		}
		ident, ntResp, peer, err := req.MSCHAPv2.parse()
		authChal, chalErr := hex.DecodeString(req.MSCHAPv2.AuthenticatorChal)
		if err != nil || chalErr != nil || len(authChal) != 16 || len(peer) != 16 || len(ntResp) != 24 {
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "malformed MS-CHAPv2 response")
			return reject("invalid credentials")
		}
		name := req.Username
		var proof []byte
		u := localUser
		if useLocal || (!multi && hasLocal) {
			hash, err := hex.DecodeString(u.NTHash)
			if !u.Disabled && err == nil && mschap.VerifyNTResponse(hash, authChal, peer, name, ntResp) {
				user, source, proof = u, "local", mschap.HashNtPasswordHash(hash)
			}
		} else if multi {
			if !matched {
				return routeFailure(identity.Denied, "")
			}
			res, outcome := snap.Directory.RoutedAD(ctx, route.Source, wireName, nil)
			if outcome != identity.Granted {
				return routeFailure(outcome, domainLookupReason(outcome))
			}
			name = wireName
			proof, outcome = verifyAtJoin(ctx, route, res.Username, res.SID, mschap.ChallengeHash(peer, authChal, name), ntResp)
			if outcome != identity.Granted {
				reason := "invalid credentials"
				if outcome == identity.Unreachable {
					reason = "AD join point unavailable: " + route.Join
				}
				return routeFailure(outcome, reason)
			}
			accountSID = res.SID
			user, userLoc, source = model.User{ExpiresAt: res.ExpiresAt, Username: res.Username, Groups: res.Groups, MFASecret: res.MFASecret}, res.Loc, res.Source
		} else if w := d.Winbind; w != nil {
			account, valid := w.account(name)
			if valid {
				name = account
				res, outcome := snap.Directory.ADAccount(ctx, w.Source, name)
				failureReason := "AD directory lookup unavailable"
				if outcome == identity.Granted {
					failureReason = "AD domain verification unavailable (winbind)"
					proof, outcome = w.verify(ctx, name, mschap.ChallengeHash(peer, authChal, name), ntResp)
				}
				if outcome == identity.Unreachable {
					d.logAuthBy(w.Source, req.NASIP, req.NASPort, req.Username, req.Method, "error", failureReason)
					return reject("identity source unavailable")
				}
				if outcome == identity.Granted {
					accountSID = res.SID
					user = model.User{ExpiresAt: res.ExpiresAt, Username: res.Username, Groups: res.Groups, MFASecret: res.MFASecret}
					source, userLoc = w.Source, res.Loc
				}
			}
		}
		if proof == nil {
			d.noteFailure(req.Username)
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "")
			return reject("invalid credentials")
		}
		mschapIdent = ident
		mschapSuccess = mschap.GenerateAuthenticatorResponse(proof, ntResp, peer, authChal, name)
		clear(proof)
	case "ad-machine-tls":
		if snap.Site == nil || snap.Site.RadiusMachine == nil || req.MachineContext != snap.Site.RadiusMachine.ID() || !model.MachineDNS(req.Username) {
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "invalid machine certificate context or DNS SAN")
			return reject("invalid machine certificate")
		}
		source = snap.Site.RadiusMachine.Source
		machine, outcome := snap.Directory.MachineAccount(ctx, source, req.Username)
		if outcome != identity.Granted {
			d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", domainLookupReason(outcome))
			return reject("AD computer account unavailable")
		}
		accountSID = machine.SID
		req.Username = machine.Username
		user = model.User{Username: machine.Username, Groups: machine.Groups, ExpiresAt: machine.ExpiresAt}
		userLoc = machine.Loc
	case "eap-tls":
		if req.Username == "" {
			d.logAuth(req.NASIP, req.NASPort, "", req.Method, "invalid", "missing certificate identity")
			return reject("missing certificate identity")
		}
		if d.locked(req.Username) {
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "locked", "")
			return reject("locked")
		}
		if multi {
			if useLocal {
				if localUser.Disabled {
					d.logAuthBy("local", req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "certificate account disabled")
					return reject("certificate account unavailable")
				}
				user, source = localUser, "local"
				break
			}
			if !matched {
				return routeFailure(identity.Denied, "certificate account unavailable")
			}
			res, outcome := snap.Directory.RoutedAD(ctx, route.Source, wireName, nil)
			if outcome != identity.Granted {
				return routeFailure(outcome, domainLookupReason(outcome))
			}
			accountSID = res.SID
			user, userLoc, source = model.User{ExpiresAt: res.ExpiresAt, Username: res.Username, Groups: res.Groups, MFASecret: res.MFASecret}, res.Loc, res.Source
			break
		}
		identity, ok := snap.Directory.LookupCertificate(ctx, req.Username)
		if !ok {
			d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "certificate account unavailable")
			return reject("certificate account unavailable")
		}
		accountSID = identity.SID
		user, userLoc, source = model.User{ExpiresAt: identity.ExpiresAt, Username: identity.Username, Groups: identity.Groups, MFASecret: identity.MFASecret}, identity.Loc, identity.Source
	default:
		d.logAuth(req.NASIP, req.NASPort, req.Username, req.Method, "invalid", "unsupported method")
		return reject("unsupported method")
	}

	// 2. Policy evaluation (docs/design.md section 4.3).
	dev, entry, _ := snap.DeviceByIP(req.NASIP)
	if userLoc == nil && snap.Directory != nil {
		userLoc = snap.Directory.Zone(user.TZ, user.Groups)
	}
	var ssid, ap, site, accessType string
	if d.requestEndpoint != nil {
		accessType = d.requestEndpoint.AccessType
		ssid, ap, site = d.requestEndpoint.SSID, d.requestEndpoint.RegisteredAP, d.requestEndpoint.AccessSite
	}
	policyMethod := req.Method
	if req.peap {
		policyMethod = "peap-mschapv2"
	}
	res := snap.Policies.Evaluate(policy.Request{
		SSID: ssid, AccessPoint: ap, AccessSite: site,
		Username:       req.Username,
		UserGroups:     user.Groups,
		EndpointGroups: endpointGroups,
		Device:         dev.Name,
		DeviceEntry:    entry.Name,
		DeviceIP:       req.NASIP,
		DeviceGroups:   dev.Groups,
		Protocol:       "radius",
		AccessType:     accessType, RadiusMethod: policyMethod, RadiusSource: source, NASPortType: req.PortType,
		Time:    time.Now(),
		UserLoc: userLoc,
	})
	requestEndpoint := d.requestEndpoint
	d.requestEndpoint = reportedEndpoint(requestEndpoint, res.PolicyName, res.Outputs.AccessType)
	audit := func(result, reason string, reply authResponse) {
		d.logDecision(req, dev, snap.Version, res.PolicyName, result, reason, reply)
	}
	if !res.Allowed {
		audit("deny", res.PolicyNameOr("默认拒绝"), nil)
		d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", "policy: "+res.PolicyNameOr("默认拒绝"))
		return reject("not authorized")
	}
	resp, err := radiusReply(res.Outputs.Radius, dev.Vendor)
	if err != nil {
		d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", err.Error())
		audit("deny", err.Error(), nil)
		return reject("authorization attributes unavailable")
	}
	if snap.MFAProtocols.Effective("radius", res.Outputs.MFA).NeedsOTP(user.MFASecret != "") && (req.Method != "pap" || req.State == "") {
		if user.MFASecret == "" {
			d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", "MFA enrollment required")
			return reject("MFA enrollment required")
		}
		if req.Method != "pap" || !req.papChallenge {
			d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", "TOTP requires a PAP Access-Challenge exchange")
			return reject("TOTP requires a PAP Access-Challenge exchange")
		}
		token, err := d.challenges.issue(req.binding(requestEndpoint), snap, time.Now(), snapshot.Resolved{SID: accountSID, ExpiresAt: user.ExpiresAt, Username: user.Username, Groups: user.Groups, Source: source, MFASecret: user.MFASecret, Loc: userLoc})
		if err != nil {
			d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "error", "challenge unavailable")
			return reject("challenge unavailable")
		}
		return http.StatusOK, authResponse{"State": "0x" + token, "Reply-Message": "Enter your one-time code"}
	}
	if req.Method == "ad-machine-tls" {
		resp["User-Name"] = restReplyValues{Op: ":=", Values: []string{radiusString.Replace(user.Username)}}
	}
	if limit := res.Outputs.MaxWirelessDevices; limit > 0 {
		account := user.Username
		if accountSID != "" {
			account = accountSID
		} else if snap.Directory.IsADSource(source) {
			principal, outcome := snap.Directory.RoutedAD(ctx, source, user.Username, nil)
			if outcome != identity.Granted || principal.SID == "" {
				audit("deny", "wireless quota account unavailable", nil)
				return reject("wireless quota account unavailable")
			}
			account = principal.SID
		}
		if err := d.reserveStation(ctx, source, account, limit, user.ExpiresAt, resp); err != nil {
			audit("deny", err.Error(), nil)
			d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", err.Error())
			return reject(err.Error())
		}
	}
	// Directory checks, MFA and station reservations may finish later than
	// the initial password check. Cap the actual reply and its audit together.
	if user.ExpiresAt != nil {
		remaining := accountSecondsRemaining(*user.ExpiresAt)
		seconds, ok := takeSessionTimeout(resp, remaining)
		if !ok || seconds < 1 {
			reason := "invalid Session-Timeout"
			if remaining == 0 {
				reason = "account expired"
			}
			audit("deny", reason, nil)
			d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "denied", reason)
			return reject("not authorized")
		}
		resp["Session-Timeout"] = strconv.Itoa(seconds)
	}
	d.logins.remember(req, d.requestEndpoint, time.Now())
	audit("permit", "", resp)
	d.logAuthBy(source, req.NASIP, req.NASPort, req.Username, req.Method, "success", res.PolicyNameOr(""))
	// MS-CHAPv2 must echo the authenticator response in MS-CHAP2-Success
	// (ident byte + "S=..." message). The attribute is binary, so the
	// value ships as a 0x-prefixed hex string, which FreeRADIUS value
	// parsing turns back into octets.
	if req.Method == "mschapv2" {
		resp["MS-CHAP2-Success"] = fmt.Sprintf("0x%02x%s", mschapIdent, hex.EncodeToString([]byte(mschapSuccess)))
	}
	if len(resp) == 0 {
		resp = authResponse{"Reply-Message": "Access granted"}
	}
	return http.StatusOK, resp
}

func normalizeStatus(s string) string {
	switch s {
	case "Start":
		return "start"
	case "Stop":
		return "stop"
	case "Interim-Update", "Alive":
		return "update"
	default:
		return strings.ToLower(s)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func domainLookupReason(outcome identity.Outcome) string {
	if outcome == identity.Unreachable {
		return "AD directory unavailable"
	}
	return "AD account or credentials rejected"
}
