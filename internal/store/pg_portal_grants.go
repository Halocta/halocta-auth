package store

import (
	"context"
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

var (
	grantIDPattern = regexp.MustCompile("^[0-9a-f]{32}$")
	grantDigest    = regexp.MustCompile("^[0-9a-f]{64}$")
	errGrantDenied = errors.New("portal grant denied")
	errGrantLimit  = errors.New("portal device limit")
)

func validGrantRequest(req model.PortalGrantRequest) bool {
	g := req.Grant
	mac, err := net.ParseMAC(g.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != g.MAC || g.MAC == "00:00:00:00:00:00" ||
		!model.ValidPortalSlug(g.Portal) || !grantDigest.MatchString(g.Network) || g.Version <= 0 {
		return false
	}
	switch req.Action {
	case "lookup":
		return g.ID == ""
	case "reserve", "activate", "cancel", "check":
		return grantIDPattern.MatchString(g.ID)
	}
	return false
}

// PortalGrant serializes a single device binding, not all portal traffic.
// Configuration changes take the exclusive half of the first lock. Runtime
// grants neither bump the configuration version nor modify endpoint groups.
func (p *PG) PortalGrant(ctx context.Context, node Node, hash string, req model.PortalGrantRequest) (model.PortalGrantResult, error) {
	if !validGrantRequest(req) {
		return model.PortalGrantResult{Reason: "invalid request"}, nil
	}
	var result model.PortalGrant
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", configWriteLock); err != nil {
			return err
		}
		// Recheck the live enrollment after HTTP authentication. A reassignment,
		// revoked token or a disabled RADIUS service must fail closed.
		var enrolled time.Time
		if err := tx.QueryRow(ctx, `SELECT created_at FROM nodes
			WHERE id=$1 AND site=$2 AND token_hash=$3 AND token_hash<>'' AND NOT disabled
			AND 'radius'=ANY(services) FOR SHARE`, node.ID, node.Site, hash).Scan(&enrolled); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		g := req.Grant
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(1,hashtext($1))`, strings.Join([]string{node.Site, g.Portal, g.Network, g.MAC}, "/")); err != nil {
			return err
		}
		if req.Action == "cancel" {
			// A lost response can be retried, even after a different binding has
			// been created. Never cancel an activation or another node's hold.
			cancelled, err := scanPortalGrant(tx.QueryRow(ctx, `UPDATE site_portal_grants SET state='revoked'
				WHERE site=$1 AND portal=$2 AND network=$3 AND mac=$4 AND id=$5 AND version=$6
					AND issuing_node=$7 AND issuing_node_created=$8 AND state IN ('reserved','revoked')
				RETURNING `+portalGrantColumns, node.Site, g.Portal, g.Network, g.MAC, g.ID, g.Version, node.ID, enrolled))
			if errors.Is(err, pgx.ErrNoRows) {
				return errGrantDenied
			}
			result = cancelled.PortalGrant
			return err
		}
		existing, err := scanPortalGrant(tx.QueryRow(ctx, "SELECT "+portalGrantColumns+` FROM site_portal_grants
			WHERE site=$1 AND portal=$2 AND network=$3 AND mac=$4 AND state IN ('reserved','active') FOR UPDATE`,
			node.Site, g.Portal, g.Network, g.MAC))
		found := err == nil
		if !found && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// A near-expired reservation must not be activated while another
		// device claims its slot. Take the owner lock before reading DB time.
		var owner string
		if req.Action == "reserve" && g.DeviceLimit > 0 {
			owner = g.Owner
		} else if req.Action == "activate" && existing.DeviceLimit > 0 {
			owner = existing.Owner
		}
		if owner != "" {
			if !grantDigest.MatchString(owner) {
				return errGrantDenied
			}
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(2,hashtext($1))`, node.Site+"/"+g.Portal+"/"+owner); err != nil {
				return err
			}
		}
		var root model.PortalSettings
		var version int64
		var now time.Time
		err = tx.QueryRow(ctx, `SELECT COALESCE((SELECT MAX(version) FROM config_versions),0),
			COALESCE((SELECT value FROM settings WHERE section='portal'),'{}'::jsonb),clock_timestamp()`).Scan(&version, &root, &now)
		if err != nil {
			return err
		}
		root = root.WithSponsorScope()
		profile := root.ByPath(g.Portal)
		if version != g.Version || (!root.Enabled && !root.GatewayEnabled) || profile == nil || !profile.OpenAt(now) {
			return errGrantDenied
		}
		live := found && existing.Version == g.Version && now.Before(existing.ExpiresAt)
		issuer := existing.node == node.ID && existing.enrolled.Equal(enrolled)
		if req.Action == "reserve" {
			if err := validatePortalReservation(ctx, tx, *profile, &g, now, req.Action); err != nil {
				return err
			}
			if live && existing.ID == g.ID {
				if !issuer || !sameReservation(existing.PortalGrant, g) {
					return errGrantDenied
				}
				result = existing.PortalGrant
				return nil
			}
			if live && existing.State == "reserved" {
				return errGrantDenied
			}
			result, err = reservePortalGrant(ctx, tx, node, enrolled, g, now)
			return err
		}
		if !live || (g.ID != "" && existing.ID != g.ID) {
			return errGrantDenied
		}
		result = existing.PortalGrant
		switch req.Action {
		case "lookup":
			if result.State != "active" || !now.Before(result.RememberUntil) {
				return errGrantDenied
			}
		case "activate":
			if !issuer {
				return errGrantDenied
			}
		}
		// Validate stored values, never a node-supplied replacement payload.
		if err := validatePortalReservation(ctx, tx, *profile, &result, now, req.Action); err != nil {
			return err
		}
		if req.Action == "activate" && result.State == "reserved" {
			result.State = "active"
			result.CreatedAt = now
			result.ExpiresAt = grantDeadline(now, time.Duration(result.Minutes)*time.Minute, result.LimitUntil)
			var remember *time.Time
			if result.RememberMinutes > 0 {
				result.RememberUntil = grantDeadline(now, time.Duration(result.RememberMinutes)*time.Minute, &result.ExpiresAt)
				remember = &result.RememberUntil
			}
			_, err = tx.Exec(ctx, `UPDATE site_portal_grants SET state='active', created_at=$3, expires_at=$4,
				remember_until=$5, limit_until=$6, remember_minutes=$7 WHERE site=$1 AND id=$2`, node.Site, g.ID, now, result.ExpiresAt, remember, result.LimitUntil, result.RememberMinutes)
			return err
		}
		return nil
	})
	switch {
	case errors.Is(err, errGrantDenied), errors.Is(err, errGrantLimit):
		return model.PortalGrantResult{Reason: err.Error()}, nil
	case err != nil:
		return model.PortalGrantResult{}, err
	default:
		return model.PortalGrantResult{Allowed: true, Grant: &result}, nil
	}
}

func sameReservation(a, b model.PortalGrant) bool {
	if a.LimitUntil == nil && b.LimitUntil != nil || a.LimitUntil != nil && (b.LimitUntil == nil || !a.LimitUntil.Equal(*b.LimitUntil)) {
		return false
	}
	a.LimitUntil, b.LimitUntil = nil, nil
	a.CreatedAt, a.ExpiresAt, a.RememberUntil, a.State = b.CreatedAt, b.ExpiresAt, b.RememberUntil, b.State
	return a == b
}

func grantDeadline(now time.Time, d time.Duration, limit *time.Time) time.Time {
	end := now.Add(d)
	if limit != nil && limit.Before(end) {
		return *limit
	}
	return end
}

func validatePortalReservation(ctx context.Context, tx pgx.Tx, p model.PortalSettings, g *model.PortalGrant, now time.Time, action string) error {
	rule, ok := p.DeviceAccess[g.Flow]
	if !ok || p.ValidateDeviceAccess() != nil || rule.EndpointGroup != g.EndpointGroup || g.Minutes < 1 || g.Minutes > rule.Minutes ||
		g.RememberMinutes < 0 || g.RememberMinutes > min(g.Minutes, rule.RememberMinutes) ||
		g.Actor == "" || g.Policy == "" || (p.AccessPolicy != "" && p.AccessPolicy != g.Policy) {
		return errGrantDenied
	}
	for _, s := range []string{g.Actor, g.Source, g.Policy, g.SponsorSID} {
		if len(s) > 512 || strings.IndexFunc(s, unicode.IsControl) >= 0 || strings.TrimSpace(s) != s {
			return errGrantDenied
		}
	}
	subject := "guest:" + g.MAC
	var limit, minutes int
	switch g.Flow {
	case "registration":
		if !(g.Method == "self-register" && p.GuestRegistration == "self" && g.Actor == subject ||
			g.Method == "sponsor" && p.AllowsGuestApplication()) {
			return errGrantDenied
		}
		limit, minutes = p.RegistrationDeviceLimit, p.GuestMinutes
		if minutes == 0 {
			minutes = 60
		}
	case "signup":
		if (g.Method != "signup" && g.Method != "signup-login") || g.LimitUntil == nil {
			return errGrantDenied
		}
		limit, minutes = p.SignupDeviceLimit, p.SignupMinutes
	case "password", "byod":
		if g.Method != g.Flow || (g.Source != "local" && (g.RememberMinutes > 0 || (g.Flow == "password" && len(p.LoginGroups) > 0))) {
			return errGrantDenied
		}
		subject = g.Actor
		if g.Flow == "byod" {
			minutes = p.BYODMinutes
		}
	default:
		return errGrantDenied
	}
	if g.Subject != subject || limit != g.DeviceLimit || (limit > 0 && g.Owner == "") || (g.Owner != "" && !grantDigest.MatchString(g.Owner)) ||
		(g.Method != "sponsor" && g.SponsorSID != "") {
		return errGrantDenied
	}
	if minutes > 0 {
		g.Minutes = min(g.Minutes, minutes)
		g.RememberMinutes = min(g.RememberMinutes, g.Minutes)
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM endpoint_groups WHERE name=$1)
		AND NOT EXISTS(SELECT FROM endpoints WHERE mac=$2 AND NOT enabled)`, rule.EndpointGroup, g.MAC).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return errGrantDenied
	}
	expires, err := portalGrantAccount(ctx, tx, p, g, action)
	if err != nil {
		return err
	}
	for _, v := range []*time.Time{p.AccessUntil, expires} {
		if v != nil && (g.LimitUntil == nil || v.Before(*g.LimitUntil)) {
			g.LimitUntil = v
		}
	}
	if g.LimitUntil != nil {
		v := g.LimitUntil.UTC().Truncate(time.Microsecond)
		if !now.Before(v) {
			return errGrantDenied
		}
		g.LimitUntil = &v
	}
	return nil
}

// Verify the current directory source and local account independently of
// the browser. A sponsor may use the same source-qualified login accepted
// by Directory.LookupSponsor. Keep the original actor for node rechecks.
func portalGrantAccount(ctx context.Context, tx pgx.Tx, p model.PortalSettings, g *model.PortalGrant, action string) (*time.Time, error) {
	if g.Method != "sponsor" && g.Method != "byod" && g.Method != "password" {
		return nil, nil
	}
	login := g.Actor
	if g.Method == "sponsor" {
		if source, name, ok := strings.Cut(login, `\`); ok {
			if source != g.Source || name == "" || strings.Contains(name, `\`) {
				return nil, errGrantDenied
			}
			login = name
		}
	}
	var expires *time.Time
	if g.Source != "local" {
		// Live group mappings are evaluated on the authenticating node.
		// Individually assigned sponsors must also match an imported AD SID.
		explicit := g.Method == "sponsor" && (p.SponsorGroup == "" || p.HasGuestGroup([]string{p.SponsorGroup}))
		if g.Source == "" || explicit && !p.AllowsSponsor(login, nil, g.Source, g.SponsorSID) {
			return nil, errGrantDenied
		}
		var defaults []string
		err := tx.QueryRow(ctx, `SELECT d.expires_at,i.default_groups FROM identity_sources i
			LEFT JOIN directory_users d ON d.source=i.name AND d.principal=$2
			WHERE i.name=$1 AND NOT COALESCE(d.disabled,false)
			AND (NOT $3 OR (i.type='ad' AND d.principal IS NOT NULL))`, g.Source, g.SponsorSID, explicit).Scan(&expires, &defaults)
		if errors.Is(err, pgx.ErrNoRows) || g.Method == "sponsor" && p.HasGuestGroup(defaults) {
			return nil, errGrantDenied
		}
		return expires, err
	}
	var groups []string
	var mfa bool
	err := tx.QueryRow(ctx, `SELECT groups,expires_at,mfa_secret<>'' OR EXISTS(
		SELECT FROM mfa_accounts WHERE source='local' AND principal=u.username)
		FROM users u WHERE username=$1 AND NOT disabled`, login).Scan(&groups, &expires, &mfa)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errGrantDenied
	}
	if err != nil {
		return nil, err
	}
	// Pending MFA enrollment may not yet be visible in the node snapshot.
	// Keep the freshly authenticated session, never issue a reusable login.
	if g.Method != "sponsor" && mfa {
		if action == "lookup" {
			return nil, errGrantDenied
		}
		g.RememberMinutes = 0
		g.RememberUntil = time.Time{}
	}
	if (g.Method == "sponsor" && (g.SponsorSID != "" || !p.AllowsSponsor(login, groups, "local"))) ||
		(g.Method == "byod" && !slices.Contains(groups, p.BYODGroup)) ||
		(g.Method == "password" && len(p.LoginGroups) > 0 && !slices.ContainsFunc(p.LoginGroups, func(s string) bool { return slices.Contains(groups, s) })) {
		return nil, errGrantDenied
	}
	return expires, nil
}

func reservePortalGrant(ctx context.Context, tx pgx.Tx, node Node, enrolled time.Time, g model.PortalGrant, now time.Time) (model.PortalGrant, error) {
	if g.DeviceLimit > 0 {
		var count int
		err := tx.QueryRow(ctx, `SELECT COUNT(DISTINCT mac) FROM site_portal_grants
			WHERE site=$1 AND portal=$2 AND owner_key<>'' AND owner_key=$3 AND version=$4 AND mac<>$5
			AND state IN ('reserved','active') AND expires_at>$6`, node.Site, g.Portal, g.Owner, g.Version, g.MAC, now).Scan(&count)
		if err != nil {
			return g, err
		}
		if count >= g.DeviceLimit {
			return g, errGrantLimit
		}
	}
	// Fresh authentication can replace a prior activation. A conflicting or
	// previously retired ID aborts this transaction, preserving the old row.
	_, err := tx.Exec(ctx, `UPDATE site_portal_grants SET state=CASE
			WHEN version<>$5 THEN 'stale' WHEN expires_at<=$6 THEN 'expired' ELSE 'revoked' END
		WHERE site=$1 AND portal=$2 AND network=$3 AND mac=$4 AND state IN ('reserved','active')`,
		node.Site, g.Portal, g.Network, g.MAC, g.Version, now)
	if err != nil {
		return g, err
	}
	g.State, g.CreatedAt, g.RememberUntil = "reserved", now, time.Time{}
	g.ExpiresAt = grantDeadline(now, 45*time.Second, g.LimitUntil)
	tag, err := tx.Exec(ctx, `INSERT INTO site_portal_grants
		(site,id,portal,network,mac,version,issuing_node,issuing_node_created,owner_key,flow,method,actor,
		 subject,source,sponsor_sid,endpoint_group,policy,device_limit,minutes,remember_minutes,limit_until,state,created_at,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)
		ON CONFLICT DO NOTHING`, node.Site, g.ID, g.Portal, g.Network, g.MAC, g.Version, node.ID, enrolled, g.Owner, g.Flow, g.Method, g.Actor,
		g.Subject, g.Source, g.SponsorSID, g.EndpointGroup, g.Policy, g.DeviceLimit, g.Minutes, g.RememberMinutes, g.LimitUntil, g.State, now, g.ExpiresAt)
	if err == nil && tag.RowsAffected() != 1 {
		return g, errGrantDenied
	}
	return g, err
}

type storedPortalGrant struct {
	model.PortalGrant
	node     string
	enrolled time.Time
}

const portalGrantColumns = `id,portal,network,mac,version,issuing_node,issuing_node_created,owner_key,
	flow,method,actor,subject,source,sponsor_sid,endpoint_group,policy,device_limit,minutes,
	remember_minutes,limit_until,state,created_at,expires_at,remember_until`

func scanPortalGrant(row pgx.Row) (storedPortalGrant, error) {
	var g storedPortalGrant
	var remember *time.Time
	err := row.Scan(&g.ID, &g.Portal, &g.Network, &g.MAC, &g.Version, &g.node, &g.enrolled, &g.Owner,
		&g.Flow, &g.Method, &g.Actor, &g.Subject, &g.Source, &g.SponsorSID, &g.EndpointGroup, &g.Policy, &g.DeviceLimit,
		&g.Minutes, &g.RememberMinutes, &g.LimitUntil, &g.State, &g.CreatedAt, &g.ExpiresAt, &remember)
	if remember != nil {
		g.RememberUntil = *remember
	}
	return g, err
}

// Delegated operators can only act on grants issued for the current
// configuration. A deleted portal's URL may be reused by a new portal.
func (p *PG) delegatedGrantVersion(ctx context.Context, site, portal string) (*int64, error) {
	scope, custom := ctx.Value(managementScopeKey{}).(managementScope)
	if !custom {
		return nil, nil
	}
	if !slices.Contains(scope.sites, site) {
		return nil, ErrNotFound
	}
	var root model.PortalSettings
	var version int64
	err := p.pool.QueryRow(ctx, `SELECT COALESCE((SELECT MAX(version) FROM config_versions),0),
      COALESCE((SELECT value FROM settings WHERE section='portal'),'{}'::jsonb)`).Scan(&version, &root)
	if err != nil {
		return nil, err
	}
	profile := root.ByPath(portal)
	if profile == nil {
		return nil, ErrNotFound
	}
	id := profile.AppScope
	if profile == &root {
		id = "default"
	} else if !model.ValidPortalAppScope(id) {
		return nil, ErrNotFound
	}
	if !slices.Contains(scope.portals, id) {
		return nil, ErrNotFound
	}
	return &version, nil
}

func (p *PG) ListPortalGrants(ctx context.Context, site, portal, mac string) ([]model.PortalGrant, bool, error) {
	delegated, err := p.delegatedGrantVersion(ctx, site, portal)
	if err != nil {
		return nil, false, err
	}
	var now time.Time
	var version int64
	err = p.pool.QueryRow(ctx, `SELECT clock_timestamp(),COALESCE((SELECT MAX(version) FROM config_versions),0)
		FROM sites WHERE name=$1`, site).Scan(&now, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	// Older live grants must stay visible even after many failed or expired
	// attempts. A MAC filter runs before truncation, across every network.
	const pageSize = 500
	rows, err := p.pool.Query(ctx, "SELECT "+portalGrantColumns+` FROM site_portal_grants
		WHERE site=$1 AND portal=$2 AND ($3='' OR mac=$3)
        AND ($7::bigint IS NULL OR (version=$7 AND $7=$4))
		ORDER BY (version=$4 AND expires_at>$5 AND state IN ('reserved','active')) DESC,
		created_at DESC,id LIMIT $6`, site, portal, mac, version, now, pageSize+1, delegated)
	if err != nil {
		return nil, false, err
	}
	grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.PortalGrant, error) {
		g, err := scanPortalGrant(row)
		if g.State == "active" || g.State == "reserved" {
			switch {
			case !now.Before(g.ExpiresAt):
				g.State = "expired"
			case g.Version != version:
				g.State = "stale"
			}
		}
		return g.PortalGrant, err
	})
	if err != nil {
		return nil, false, err
	}
	if len(grants) > pageSize {
		return grants[:pageSize], true, nil
	}
	return grants, false, nil
}

func (p *PG) RevokePortalGrant(ctx context.Context, site, portal, id string) error {
	delegated, err := p.delegatedGrantVersion(ctx, site, portal)
	if err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `UPDATE site_portal_grants SET state='revoked'
        WHERE site=$1 AND portal=$2 AND id=$3 AND ($4::bigint IS NULL OR
        (version=$4 AND $4=(SELECT MAX(version) FROM config_versions)))`, site, portal, id, delegated)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
