package identity

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"halocta/internal/model"
)

type DirectoryTLSInfo struct {
	Endpoint  string    `json:"endpoint"`
	Transport string    `json:"transport"`
	Version   string    `json:"version"`
	Subject   string    `json:"subject"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ProbeDirectoryTLS uses the authentication provider's verified connection
// setup, then closes the connection without binding or searching.
func ProbeDirectoryTLS(ctx context.Context, src model.IdentitySource) (*DirectoryTLSInfo, []Step) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if src.ValidateDirectoryTransport() != nil || !src.HasDirectoryTLS() {
		return nil, []Step{{Name: "TLS", Detail: "TLS verification requires a configured LDAPS or StartTLS endpoint"}}
	}
	l := NewLDAP(src)
	var steps []Step
	for i := range l.servers {
		server := &l.servers[i]
		if !src.UsesDirectoryTLS(server.url) {
			continue
		}
		start := time.Now()
		conn, err := l.dialServer(ctx, server)
		step := Step{Name: "TLS", MS: time.Since(start).Milliseconds()}
		if err != nil {
			step.Detail = fmt.Sprintf("%s: %s", server.url, err)
			steps = append(steps, step)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		state, encrypted := conn.TLSConnectionState()
		conn.Close()
		if !encrypted || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			step.Detail = server.url + ": TLS connection was not verified"
			steps = append(steps, step)
			continue
		}
		leaf := state.PeerCertificates[0]
		subject := leaf.Subject.String()
		if subject == "" {
			names := append([]string{}, leaf.DNSNames...)
			for _, addr := range leaf.IPAddresses {
				names = append(names, addr.String())
			}
			subject = strings.Join(names, ", ")
		}
		transport := "LDAPS"
		if strings.HasPrefix(strings.ToLower(server.url), "ldap://") {
			transport = "StartTLS"
		}
		info := &DirectoryTLSInfo{
			Endpoint: server.url, Transport: transport, Version: tls.VersionName(state.Version),
			Subject: subject, ExpiresAt: leaf.NotAfter.UTC(),
		}
		step.OK, step.Detail = true, "verified "+transport+" connection to "+server.url
		return info, append(steps, step)
	}
	return nil, steps
}
