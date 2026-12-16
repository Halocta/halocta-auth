package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

var ErrAPConflict = errors.New("access point conflict")
var ErrAPInput = errors.New("invalid access point")

func readAccessPoints(ctx context.Context, tx pgx.Tx) ([]model.AccessPoint, error) {
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT value FROM settings WHERE section='access-points'").Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var aps []model.AccessPoint
	err = json.Unmarshal(raw, &aps)
	return aps, err
}

func saveAccessPoints(ctx context.Context, tx pgx.Tx, aps []model.AccessPoint) error {
	if _, err := model.NewAPIndex(aps); err != nil {
		return fmt.Errorf("%w: %s", ErrAPInput, err)
	}
	var controllers, sites []string
	for _, a := range aps {
		controllers = append(controllers, a.Controller)
		sites = append(sites, a.Site)
	}
	var missing string
	err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT x FROM unnest($1::text[]) x WHERE NOT EXISTS(SELECT FROM devices WHERE name=x) LIMIT 1),
		(SELECT x FROM unnest($2::text[]) x WHERE NOT EXISTS(SELECT FROM sites WHERE name=x) LIMIT 1),'')`, controllers, sites).Scan(&missing)
	if err != nil {
		return err
	}
	if missing != "" {
		return fmt.Errorf("%w: unknown controller or site %q", ErrAPInput, missing)
	}
	raw, err := json.Marshal(aps)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO settings(section,value) VALUES('access-points',$1::jsonb) ON CONFLICT(section) DO UPDATE SET value=excluded.value`, raw)
	return err
}

// A CSV import is create-only. A conflicting row rolls the whole batch back.
func (p *PG) ChangeAccessPoints(ctx context.Context, method, name string, rows []model.AccessPoint) error {
	return p.withWrite(ctx, "access point "+method, func(tx pgx.Tx) error {
		aps, err := readAccessPoints(ctx, tx)
		if err != nil {
			return err
		}
		pos := slices.IndexFunc(aps, func(a model.AccessPoint) bool { return a.Name == name })
		switch method {
		case "POST":
			seen := map[string]bool{}
			for _, a := range aps {
				seen[a.Name] = true
			}
			for _, a := range rows {
				if seen[a.Name] {
					return fmt.Errorf("%w: %s", ErrAPConflict, a.Name)
				}
				seen[a.Name] = true
			}
			aps = append(aps, rows...)
		case "PUT", "DELETE":
			if pos < 0 {
				return ErrNotFound
			}
			if method == "PUT" {
				aps[pos] = rows[0]
			} else {
				aps = slices.Delete(aps, pos, pos+1)
			}
		default:
			return fmt.Errorf("unknown AP operation")
		}
		slices.SortFunc(aps, func(a, b model.AccessPoint) int { return strings.Compare(a.Name, b.Name) })
		return saveAccessPoints(ctx, tx, aps)
	})
}

func checkAPReference(ctx context.Context, tx pgx.Tx, field, name string) error {
	var used bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM settings s CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN s.section='access-points' AND jsonb_typeof(s.value)='array' THEN s.value ELSE '[]'::jsonb END) a WHERE s.section='access-points' AND a->>($1::text)=$2)`, field, name).Scan(&used)
	if used {
		return fmt.Errorf("%w: reassign the registered APs before deleting %s", ErrAPConflict, name)
	}
	return err
}

// APImportChange carries the inventory state the operator reviewed. Command imports
// add identifiers; only the ordinary editor can move an AP or remove an identifier.
type APImportChange struct {
	Before *model.AccessPoint `json:"before,omitempty"`
	After  model.AccessPoint  `json:"after"`
}

func sameAP(a, b model.AccessPoint) bool {
	return a.Name == b.Name && a.Controller == b.Controller && a.Site == b.Site && a.ReportedName == b.ReportedName && slices.Equal(a.BSSIDs, b.BSSIDs)
}

func mergeCommandAPs(current []model.AccessPoint, controller string, changes []APImportChange) ([]model.AccessPoint, int, error) {
	if controller == "" || len(changes) == 0 {
		return nil, 0, fmt.Errorf("%w: empty controller or selection", ErrAPInput)
	}
	next := slices.Clone(current)
	positions := make(map[string]int, len(current))
	for i, a := range current {
		positions[a.Name] = i
	}
	seen := map[string]bool{}
	updated := 0
	for _, change := range changes {
		a := change.After
		if seen[a.Name] || a.Controller != controller {
			return nil, 0, fmt.Errorf("%w: unexpected controller or duplicate row %q", ErrAPInput, a.Name)
		}
		seen[a.Name] = true
		i, exists := positions[a.Name]
		before := change.Before
		if before != nil {
			if before.Controller != controller || before.Name != a.Name || before.Site != a.Site || (before.ReportedName != "" && before.ReportedName != a.ReportedName) || !slices.Equal(before.BSSIDs, a.BSSIDs[:min(len(a.BSSIDs), len(before.BSSIDs))]) {
				return nil, 0, fmt.Errorf("%w: command import must preserve existing assignments and identifiers", ErrAPInput)
			}
		}
		if exists && sameAP(next[i], a) {
			continue
		} // Retry after a successful commit.
		if exists != (before != nil) || (exists && !sameAP(next[i], *before)) {
			return nil, 0, fmt.Errorf("%w: inventory changed for %q; refresh preview", ErrAPConflict, a.Name)
		}
		if exists {
			next[i] = a
		} else {
			next = append(next, a)
		}
		updated++
	}
	return next, updated, nil
}

func (p *PG) ImportCommandAPs(ctx context.Context, controller string, changes []APImportChange) (int, error) {
	var count int
	unchanged := errors.New("already imported")
	err := p.withWrite(ctx, "AP command output import", func(tx pgx.Tx) error {
		current, err := readAccessPoints(ctx, tx)
		if err != nil {
			return err
		}
		next, n, err := mergeCommandAPs(current, controller, changes)
		if err != nil {
			return err
		}
		if n == 0 {
			return unchanged
		}
		count = n
		slices.SortFunc(next, func(a, b model.AccessPoint) int { return strings.Compare(a.Name, b.Name) })
		return saveAccessPoints(ctx, tx, next)
	})
	if errors.Is(err, unchanged) {
		return 0, nil
	}
	return count, err
}
