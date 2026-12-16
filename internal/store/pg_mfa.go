package store

import (
	"context"
	"errors"
	"halocta/internal/model"
	"time"

	"github.com/jackc/pgx/v5"
)

// Invitation and enrollment session handles are independent random bearer tokens.
// Only their digests are stored. Pending material never enters a node snapshot.
var ErrMFAState = errors.New("enrollment expired or already changed")

type MFAIdentity struct {
	DirectoryEmail string `json:"-"`
	Source         string `json:"source"`
	Principal      string `json:"principal"`
	Username       string `json:"username"`
}
type MFAStatus struct {
	Email       string     `json:"email,omitempty"`
	EmailManual bool       `json:"email_manual,omitempty"`
	Disabled    bool       `json:"disabled"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	MFAIdentity
	LoginName    string   `json:"login_name,omitempty"`
	Phase        string   `json:"phase"`
	Revision     int64    `json:"revision"`
	PendingNodes []string `json:"pending_nodes"`
}

const nextMFARevision = "(SELECT coalesce(max(version),0)+1 FROM config_versions)"

// Wait for the actual verifier, including nodes that are currently offline.
// A downloaded snapshot alone does not mean the running daemon loaded it.
const pendingMFANodes = `ARRAY(SELECT n.site || '/' || coalesce(nullif(n.name,''),n.id) || '/' || svc FROM nodes n CROSS JOIN LATERAL unnest(n.services) svc
 WHERE n.token_hash<>'' AND svc IN ('tacacs','radius')
 AND coalesce((n.status->'service_status'->svc->>'mfa_version')::bigint,0)<a.revision
 ORDER BY n.site,n.name,svc)`

// ImportDirectoryUser only records an AD reference. Enrollment and node policy
// start separately when the administrator issues an invitation.
func (p *PG) ImportDirectoryUser(ctx context.Context, a MFAIdentity, login string) error {
	return p.withWrite(ctx, "import AD directory user", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO directory_users(source,principal,username,login_name,email)
 SELECT name,$2,$3,$4,$5 FROM identity_sources WHERE name=$1 AND type='ad'
 ON CONFLICT(source,principal) DO UPDATE SET username=excluded.username,login_name=excluded.login_name,email=CASE WHEN directory_users.email_manual THEN directory_users.email ELSE excluded.email END`, a.Source, a.Principal, a.Username, login, a.DirectoryEmail)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrNotFound
		}
		return err
	})
}

func (p *PG) MFAList(ctx context.Context) ([]MFAStatus, error) {
	rows, err := p.pool.Query(ctx, `SELECT coalesce(d.source,a.source), coalesce(d.principal,a.principal),
 coalesce(d.username,a.username), coalesce(d.login_name,a.username), coalesce(a.phase,'unbound'),coalesce(a.revision,0),coalesce(d.disabled,false),d.expires_at,coalesce(d.email,''),coalesce(d.email_manual,false),`+pendingMFANodes+`
 FROM mfa_accounts a FULL JOIN directory_users d USING(source,principal)
 ORDER BY 1,3,2`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []MFAStatus{}
	for rows.Next() {
		var a MFAStatus
		if err := rows.Scan(&a.Source, &a.Principal, &a.Username, &a.LoginName, &a.Phase, &a.Revision, &a.Disabled, &a.ExpiresAt, &a.Email, &a.EmailManual, &a.PendingNodes); err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, rows.Err()
}

func (p *PG) MFAInvite(ctx context.Context, a MFAIdentity, digest []byte, recover bool) error {
	return p.withWrite(ctx, "MFA enrollment invitation", func(tx pgx.Tx) error {
		// Active legacy factors require explicit recovery as well.
		var legacy string
		if a.Source == "local" {
			if err := tx.QueryRow(ctx, "SELECT mfa_secret FROM users WHERE username=$1 AND NOT disabled FOR UPDATE", a.Principal).Scan(&legacy); err != nil {
				return err
			}
		}
		if legacy != "" && !recover {
			return ErrMFAState
		}
		tag, err := tx.Exec(ctx, `INSERT INTO mfa_accounts(source,principal,username,local_account,directory_source,invite_hash,expires_at,revision)
 VALUES ($1,$2,$3,CASE WHEN $1='local' THEN $2 END,CASE WHEN $1<>'local' THEN $1 END,$4,now()+interval '15 minutes',`+nextMFARevision+`)
 ON CONFLICT(source,principal) DO UPDATE SET username=excluded.username, phase='waiting',active_secret='',staged_secret='',pending_secret='',session_hash=NULL,confirmed_session_hash=NULL,
 attempts=0,invite_hash=excluded.invite_hash,expires_at=excluded.expires_at,revision=excluded.revision
 WHERE mfa_accounts.phase IN ('waiting','revoked') OR $5`, a.Source, a.Principal, a.Username, digest, recover)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrMFAState
		}
		if legacy != "" {
			_, err = tx.Exec(ctx, "UPDATE users SET mfa_secret='' WHERE username=$1", a.Principal)
		}
		return err
	})
}

// Keep a managed factor with an empty secret to deny all codes until re-enrollment.
func (p *PG) MFARevoke(ctx context.Context, source, principal string, revision int64) error {
	return p.withWrite(ctx, "MFA authenticator revoked", func(tx pgx.Tx) error {
		if source == "local" {
			// Older local users can have a TOTP seed without a managed enrollment.
			tag, err := tx.Exec(ctx, `INSERT INTO mfa_accounts(source,principal,username,local_account,phase,revision)
 SELECT 'local',username,username,username,'revoked',`+nextMFARevision+`
 FROM users WHERE username=$1 AND mfa_secret<>'' AND $2::bigint=0 ON CONFLICT DO NOTHING`, principal, revision)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE users SET mfa_secret='' WHERE username=$1 AND mfa_secret<>''", principal); err != nil {
				return err
			}
			if tag.RowsAffected() == 1 {
				return nil
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE mfa_accounts SET phase='revoked', active_secret='', staged_secret='', pending_secret='',
 invite_hash=NULL, session_hash=NULL, confirmed_session_hash=NULL, expires_at=NULL, attempts=0, revision=`+nextMFARevision+`
 WHERE source=$1 AND principal=$2 AND revision=$3 AND phase<>'revoked'`, source, principal, revision)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrMFAState
		}
		return err
	})
}

func (p *PG) MFAInviteIdentity(ctx context.Context, hash []byte) (MFAIdentity, error) {
	var a MFAIdentity
	err := p.pool.QueryRow(ctx, `UPDATE mfa_accounts a SET attempts=attempts+1 WHERE invite_hash=$1 AND expires_at>now() AND attempts<5
 RETURNING source,principal,coalesce((SELECT login_name FROM directory_users d WHERE d.source=a.source AND d.principal=a.principal),username)`, hash).Scan(&a.Source, &a.Principal, &a.Username)
	return a, err
}

func (p *PG) MFABegin(ctx context.Context, a MFAIdentity, invite, session []byte, oldSecret, server string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE mfa_accounts SET invite_hash=NULL,session_hash=$3,pending_secret=halocta_write_text('pending:'||jsonb_build_array(source,principal)::text,$4),expires_at=now()+interval '5 minutes',attempts=0
 WHERE source=$1 AND principal=$2 AND ((invite_hash=$5 AND expires_at>now() AND phase='waiting')
 OR ($5::bytea IS NULL AND phase='active' AND halocta_read_text('factor:'||jsonb_build_array(source,principal)::text,active_secret)=$6 AND $6<>''))`, a.Source, a.Principal, session, server, invite, oldSecret)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrMFAState
	}
	return err
}

func (p *PG) MFAPending(ctx context.Context, session []byte) (MFAIdentity, string, error) {
	var a MFAIdentity
	var server string
	err := p.pool.QueryRow(ctx, `UPDATE mfa_accounts SET attempts=attempts+1 WHERE session_hash=$1 AND expires_at>now() AND attempts<5
 RETURNING source,principal,username,halocta_read_text('pending:'||jsonb_build_array(source,principal)::text,pending_secret)`, session).Scan(&a.Source, &a.Principal, &a.Username, &server)
	return a, server, err
}

func (p *PG) MFACancel(ctx context.Context, session []byte) error {
	_, err := p.pool.Exec(ctx, `UPDATE mfa_accounts SET session_hash=NULL,pending_secret='',expires_at=NULL WHERE session_hash=$1`, session)
	return err
}

func (p *PG) MFAConfirm(ctx context.Context, session []byte, secret string) error {
	return p.withWrite(ctx, "MFA enrollment confirmed", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE mfa_accounts SET phase=CASE WHEN phase='active' THEN 'preparing' ELSE 'retiring' END,
 staged_secret=halocta_write_text('factor:'||jsonb_build_array(source,principal)::text,$2), pending_secret='',confirmed_session_hash=session_hash,session_hash=NULL, expires_at=NULL,revision=`+nextMFARevision+`
 WHERE session_hash=$1 AND expires_at>now() AND phase IN ('waiting','active')`, session, secret)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrMFAState
		}
		return err
	})
}

// MFAReady only accepts a session that has already confirmed this factor.
func (p *PG) MFAReady(ctx context.Context, session []byte) (bool, error) {
	var ready bool
	err := p.pool.QueryRow(ctx, `SELECT phase='active' AND cardinality(`+pendingMFANodes+`)=0
 FROM mfa_accounts a WHERE confirmed_session_hash=$1`, session).Scan(&ready)
	return ready, err
}

// Reconcile is retryable after either a heartbeat or a management restart.
func (p *PG) MFAAdvance(ctx context.Context) (bool, error) {
	const eligible = " FROM mfa_accounts a WHERE phase IN ('retiring','preparing') AND cardinality(" + pendingMFANodes + ")=0"
	var ready bool
	if err := p.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1"+eligible+")").Scan(&ready); err != nil || !ready {
		return false, err
	}
	err := p.withWrite(ctx, "MFA credential transition", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE mfa_accounts SET active_secret=CASE WHEN phase='preparing' THEN '' ELSE staged_secret END,
 staged_secret=CASE WHEN phase='preparing' THEN staged_secret ELSE '' END,phase=CASE WHEN phase='preparing' THEN 'retiring' ELSE 'active' END,
 revision=`+nextMFARevision+" WHERE (source,principal) IN (SELECT source,principal"+eligible+")")
		if err == nil && tag.RowsAffected() == 0 {
			return ErrMFAState
		}
		return err
	})
	if errors.Is(err, ErrMFAState) {
		return false, nil
	}
	return err == nil, err
}

func (p *PG) SetDirectoryAccess(ctx context.Context, source, principal string, disabled *bool, expires *time.Time, updateExpiry bool) error {
	return p.withWrite(ctx, "directory account access", func(tx pgx.Tx) error {
		var n int64
		if source == "local" {
			tag, err := tx.Exec(ctx, `UPDATE users SET disabled=COALESCE($2,disabled),expires_at=CASE WHEN $4 THEN $3 ELSE expires_at END WHERE username=$1`, principal, disabled, expires, updateExpiry)
			if err != nil {
				return err
			}
			n = tag.RowsAffected()
		} else {
			tag, err := tx.Exec(ctx, `INSERT INTO directory_users(source,principal,username,login_name,disabled,expires_at)
 SELECT source,principal,coalesce(d.username,a.username),coalesce(d.login_name,a.username),coalesce($3::boolean,false),$4::timestamptz
 FROM directory_users d FULL JOIN mfa_accounts a USING(source,principal) WHERE source=$1 AND principal=$2
 ON CONFLICT(source,principal) DO UPDATE SET disabled=coalesce($3,directory_users.disabled),
 expires_at=CASE WHEN $5 THEN excluded.expires_at ELSE directory_users.expires_at END`, source, principal, disabled, expires, updateExpiry)
			if err != nil {
				return err
			}
			n = tag.RowsAffected()
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// Approval recipients are part of versioned Portal snapshots. Use the same
// transaction and version bump as the full profile editor, preserving access.
func (p *PG) SetDirectoryEmail(ctx context.Context, source, principal, email string, manual bool) error {
	return p.UpdateADProfile(ctx, source, principal, nil, nil, false, &email, manual)
}

func (p *PG) DirectoryEmail(ctx context.Context, source, principal string) (string, error) {
	var email string
	err := p.pool.QueryRow(ctx, "SELECT email FROM directory_users WHERE source=$1 AND principal=$2", source, principal).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return email, err
}

func (p *PG) UpdateLocalProfile(ctx context.Context, u model.User, password, ntHash, mfa, expiry bool) error {
	if u.Groups == nil {
		u.Groups = []string{}
	}
	return p.withWrite(ctx, "user update: "+u.Username, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET full_name=$2,groups=$3,email=$4,disabled=$5,tz=$6,
 password_hash=CASE WHEN $7 THEN $8 ELSE password_hash END, nt_hash=CASE WHEN $9 THEN halocta_write_text('nt:'||username,$10) ELSE nt_hash END,
 mfa_secret=CASE WHEN $11 THEN halocta_write_text('local-factor:'||username,$12) ELSE mfa_secret END, expires_at=CASE WHEN $13 THEN $14 ELSE expires_at END,updated_at=now()
 WHERE username=$1`, u.Username, u.FullName, u.Groups, u.Email, u.Disabled, u.TZ, password, u.Hash, ntHash, u.NTHash, mfa, u.MFASecret, expiry, u.ExpiresAt)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

func (p *PG) UpdateADProfile(ctx context.Context, source, principal string, disabled *bool, expiry *time.Time, changeExpiry bool, email *string, manual bool) error {
	return p.withWrite(ctx, "directory user profile", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO directory_users(source,principal,username,login_name,disabled,expires_at,email,email_manual)
 SELECT source,principal,coalesce(d.username,a.username),coalesce(d.login_name,a.username),coalesce($3,false),$4,coalesce($6,''),$7
 FROM directory_users d FULL JOIN mfa_accounts a USING(source,principal) WHERE source=$1 AND principal=$2 AND source<>'local'
 ON CONFLICT(source,principal) DO UPDATE SET disabled=coalesce($3,directory_users.disabled),expires_at=CASE WHEN $5 THEN excluded.expires_at ELSE directory_users.expires_at END,
 email=coalesce($6,directory_users.email),email_manual=CASE WHEN $6 IS NULL THEN directory_users.email_manual ELSE $7 END`, source, principal, disabled, expiry, changeExpiry, email, manual)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}
