package store

import (
	"context"
	"slices"
)

type managementScope struct {
	sites, portals []string
}

type managementScopeKey struct{}

// WithManagementScope limits a delegated admin request. A missing scope
// preserves the existing service/admin queries. An empty grant matches nothing.
func WithManagementScope(ctx context.Context, sites, portals []string) context.Context {
	return context.WithValue(ctx, managementScopeKey{}, managementScope{append([]string{}, sites...), slices.Clone(portals)})
}

func managementSites(ctx context.Context) []string {
	scope, _ := ctx.Value(managementScopeKey{}).(managementScope)
	return scope.sites
}
