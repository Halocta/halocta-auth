package store

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

var ErrEndpointPolicyGroup = errors.New("终端组配置无效")
var ErrEndpointPolicyReference = errors.New("访问规则仍在使用该终端组，请先移除引用")

func readEndpointGroups(ctx context.Context, tx pgx.Tx) ([]model.EndpointGroup, error) {
	rows, err := tx.Query(ctx, "SELECT name, parent, description FROM endpoint_groups ORDER BY name")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[model.EndpointGroup])
}

// Run in the same transaction as policy writes. The table lock also
// serializes against older group editors that don't take configWriteLock.
func saveEndpointPolicyGroups(ctx context.Context, tx pgx.Tx, groups []model.EndpointGroup, policies []model.Policy) error {
	if len(groups) == 0 && !slices.ContainsFunc(policies, func(p model.Policy) bool { return p.Match.UsesEndpointGroups() }) {
		return nil
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE endpoint_groups IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	current, err := readEndpointGroups(ctx, tx)
	if err != nil {
		return err
	}
	parents := make(map[string]string, len(current)+len(groups))
	for _, g := range current {
		parents[g.Name] = g.Parent
	}
	// Backups used to omit endpoint groups. Merge by name so existing
	// portal grants retain their groups, even across a partial restore.
	seen := make(map[string]bool, len(groups))
	for _, g := range groups {
		if !model.ValidEndpointGroupName(g.Name) || seen[g.Name] {
			return fmt.Errorf("%w %q", ErrEndpointPolicyGroup, g.Name)
		}
		seen[g.Name] = true
		parents[g.Name] = g.Parent
	}
	// Validate the merged hierarchy before writing. Children can precede
	// parents in an export sorted by name.
	done := make(map[string]bool)
	for _, g := range groups {
		path := map[string]bool{}
		for name := g.Name; name != "" && !done[name]; name = parents[name] {
			if _, ok := parents[name]; !ok {
				return ErrGroupParent
			}
			if path[name] {
				return ErrGroupCycle
			}
			path[name] = true
		}
		for name := range path {
			done[name] = true
		}
	}
	for _, p := range policies {
		if err := p.Match.ValidateEndpointGroups(func(name string) bool { _, ok := parents[name]; return ok }); err != nil {
			return fmt.Errorf("%w %q %w", ErrEndpointPolicyGroup, p.Name, err)
		}
	}
	for _, g := range groups {
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_groups (name,parent,description) VALUES ($1,$2,$3)
			ON CONFLICT(name) DO UPDATE SET parent=EXCLUDED.parent, description=EXCLUDED.description`,
			g.Name, g.Parent, g.Description); err != nil {
			return fmt.Errorf("store: import endpoint group %q: %w", g.Name, err)
		}
	}
	return nil
}

// The group editor already holds the hierarchy lock here. Disabled rules
// retain their references while an operator prepares to enable them.
func checkEndpointPolicyGroupDeletion(ctx context.Context, tx pgx.Tx, name string) error {
	var used bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM policies
		WHERE match->'endpoint_groups' ? $1::text
		OR match->'rules' @> jsonb_build_array(jsonb_build_object(
			'field','endpoint_groups','values',jsonb_build_array($1::text))))`, name).Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrEndpointPolicyReference
	}
	return nil
}
