package store

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

var ErrPortalSponsor = errors.New("请选择已启用、未过期且不属于访客授权组的本地员工或已导入的 AD 员工")
var ErrPortalLoginGroup = errors.New("请选择已创建的本地登录用户组")
var ErrPortalSponsorInUse = errors.New("该账号、用户组或目录源仍用于门户接入，请先在门户中移除相关配置")

// The settings write, import and account mutations share configWriteLock.
// Local, directory and admin identities with the same login are distinct.
func validatePortalSettings(ctx context.Context, tx pgx.Tx, p model.PortalSettings) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if err := validateGatewayReferences(ctx, tx, p); err != nil {
		return err
	}
	p = p.WithSponsorScope()
	for _, profile := range p.Portals {
		if err := validatePortalApprovers(ctx, tx, profile); err != nil {
			return err
		}
	}
	return validatePortalApprovers(ctx, tx, p)
}

func validatePortalApprovers(ctx context.Context, tx pgx.Tx, p model.PortalSettings) error {
	for _, access := range p.DeviceAccess {
		var found bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT FROM endpoint_groups WHERE name=$1)", access.EndpointGroup).Scan(&found); err != nil {
			return err
		}
		if !found {
			return ErrPortalEndpointGroup
		}
	}
	if len(p.LoginGroups) > 0 {
		var count int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM user_groups WHERE name = ANY($1::text[])", p.LoginGroups).Scan(&count); err != nil {
			return err
		}
		if count != len(p.LoginGroups) {
			return ErrPortalLoginGroup
		}
	}
	count, recipients, err := portalSponsors(ctx, tx, p)
	if err != nil {
		return err
	}
	if count != len(p.SponsorUsers)+len(p.SponsorDirectory) {
		return ErrPortalSponsor
	}
	if p.SponsorNotification == "email" && len(recipients) == 0 {
		return ErrPortalMailbox
	}
	return nil
}

// Permissions name an account or group, so deletion must not leave a grant
// for a future namesake. Disabling or expiring an account is always allowed.
func checkSponsorDeletion(ctx context.Context, tx pgx.Tx, name string, group bool) error {
	return checkSponsorReference(ctx, tx, func(p model.PortalSettings) bool {
		if group {
			return name == p.SponsorGroup || name == p.BYODGroup || name == p.GuestGroup || slices.Contains(p.LoginGroups, name)
		}
		return slices.Contains(p.SponsorUsers, name)
	})
}

// Removing a source cascades to its imported employees. Changing its type or
// assigning all users to the guest group invalidates the same approvals.
func checkSponsorSource(ctx context.Context, tx pgx.Tx, src model.IdentitySource) error {
	if src.Type == "ad" && len(src.DefaultGroups) == 0 {
		return nil
	}
	return checkSponsorReference(ctx, tx, func(p model.PortalSettings) bool {
		if src.Type == "ad" && !p.HasGuestGroup(src.DefaultGroups) {
			return false
		}
		return slices.ContainsFunc(p.SponsorDirectory, func(s model.PortalSponsor) bool { return s.Source == src.Name })
	})
}

func checkSponsorReference(ctx context.Context, tx pgx.Tx, used func(model.PortalSettings) bool) error {
	var p model.PortalSettings
	err := tx.QueryRow(ctx, "SELECT value FROM settings WHERE section='portal'").Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if p.WithSponsorScope().AnyPortal(used) {
		return ErrPortalSponsorInUse
	}
	return nil
}
