package store

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"halocta/internal/maildelivery"
	"halocta/internal/model"
)

var (
	ErrPortalMailbox           = errors.New("请为至少一名指定的审批员工配置有效邮箱")
	ErrPortalEndpointGroup     = errors.New("请先在终端管理中创建所选终端组")
	ErrPortalEndpointGroupUsed = errors.New("此终端组仍被门户工作流使用，无法删除")
)

type portalRecipientReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// Check the same individual assignments on settings writes and recipient
// delivery. AD mappings are resolved at login, but a guest default group
// already disqualifies every account from that directory.
func portalSponsors(ctx context.Context, db portalRecipientReader, p model.PortalSettings) (int, []model.PortalRecipient, error) {
	if len(p.SponsorUsers)+len(p.SponsorDirectory) == 0 {
		return 0, nil, nil
	}
	ad := p.SponsorDirectory
	if ad == nil {
		ad = []model.PortalSponsor{}
	}
	rows, err := db.Query(ctx, `
 SELECT 'local',username,CASE WHEN $3 THEN email ELSE '' END,expires_at,groups FROM users
 WHERE username=ANY($1::text[]) AND NOT disabled AND (expires_at IS NULL OR expires_at>statement_timestamp())
 UNION ALL
 SELECT d.source,d.principal,CASE WHEN $3 THEN d.email ELSE '' END,d.expires_at,i.default_groups FROM directory_users d
 JOIN jsonb_to_recordset($2::jsonb) AS ref(source text, principal text) USING(source,principal)
 JOIN identity_sources i ON i.name=d.source AND i.type='ad'
 WHERE NOT d.disabled AND d.username<>'' AND d.login_name<>'' AND (d.expires_at IS NULL OR d.expires_at>statement_timestamp())
 ORDER BY 1,2`, p.SponsorUsers, ad, p.SponsorNotification == "email")
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var result []model.PortalRecipient
	count := 0
	for rows.Next() {
		var to model.PortalRecipient
		var groups []string
		if err := rows.Scan(&to.Source, &to.Principal, &to.Address, &to.ExpiresAt, &groups); err != nil {
			return 0, nil, err
		}
		if p.HasGuestGroup(groups) {
			continue
		}
		count++
		to.Address = strings.TrimSpace(to.Address)
		if maildelivery.Address(to.Address) {
			result = append(result, to)
		}
	}
	return count, result, rows.Err()
}

func (p *PG) PortalRecipients(ctx context.Context, profile model.PortalSettings) ([]model.PortalRecipient, error) {
	if profile.SponsorNotification != "email" {
		return nil, nil
	}
	_, recipients, err := portalSponsors(ctx, p.pool, profile)
	return recipients, err
}
