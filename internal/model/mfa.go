package model

import "time"

func AccessBlocked(disabled bool, expires *time.Time) bool {
	return disabled || (expires != nil && !time.Now().Before(*expires))
}

type DirectoryUser struct {
	Source      string     `json:"source"`
	Principal   string     `json:"principal"`
	Username    string     `json:"username"`
	LoginName   string     `json:"login_name"`
	Disabled    bool       `json:"disabled,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Email       string     `json:"email,omitempty"`
	EmailManual bool       `json:"email_manual,omitempty"`
}

// ManagedFactor identifies a local account or the immutable SID of a directory
// object. An empty secret means enrollment is required or the factor is revoked.
type ManagedFactor struct {
	Source    string `json:"source"`
	Principal string `json:"principal"`
	Secret    string `json:"secret,omitempty"`
}

// MFAUnavailable cannot be decoded as a TOTP seed. Existing protocol handlers
// therefore require a factor and reject all codes until enrollment completes.
const MFAUnavailable = "!unavailable"

// MFARequirements keeps the enrollment requirement in portable config backups.
// A restored empty database must require re-enrollment instead of password-only access.
func (cfg *Config) MFARequirements() {
	factors := make([]ManagedFactor, len(cfg.ManagedFactors))
	for i, f := range cfg.ManagedFactors {
		f.Secret = ""
		factors[i] = f
	}
	cfg.ManagedFactors = factors
}
