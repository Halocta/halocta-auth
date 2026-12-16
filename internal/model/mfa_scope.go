package model

import "fmt"

// MFAMode controls verification at sign-in, independently of factor enrollment.
type MFAMode string

const (
	MFAEnrolled MFAMode = "enrolled"
	MFARequired MFAMode = "required"
	MFAOff      MFAMode = "off"
)

func (m MFAMode) Valid() bool { return m == "" || m == MFAEnrolled || m == MFARequired || m == MFAOff }
func (m MFAMode) NeedsOTP(bound bool) bool {
	switch m {
	case MFAOff:
		return false
	case "", MFAEnrolled:
		return bound
	default:
		return true
	}
}

type MFAProtocols map[string]MFAMode

func (m MFAProtocols) Validate() error {
	for protocol, mode := range m {
		if (protocol != "radius" && protocol != "tacacs") || !mode.Valid() {
			return fmt.Errorf("invalid MFA setting for %q", protocol)
		}
	}
	return nil
}
func (m MFAProtocols) Effective(protocol string, override MFAMode) MFAMode {
	if override != "" {
		return override
	}
	if value := m[protocol]; value != "" {
		return value
	}
	return MFAEnrolled
}
