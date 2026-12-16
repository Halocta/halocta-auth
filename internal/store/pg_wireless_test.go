package store

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"

	"halocta/internal/model"
)

func TestWirelessLeaseAdmission(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires isolated PostgreSQL")
	}
	ctx := context.Background()
	db, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	applySchema(t, ctx, db)
	const clients = 12
	req := model.WirelessLeaseRequest{Source: "corp", Account: "Alice", Limit: 2, Seconds: 300}
	var wg sync.WaitGroup
	results := make([]model.WirelessLeaseResult, clients)
	requests := make([]model.WirelessLeaseRequest, clients)
	for i := range clients {
		r := req
		r.MAC = fmt.Sprintf("02:12:34:56:78:%02x", i)
		requests[i] = r
		wg.Go(func() {
			var err error
			results[i], err = db.WirelessLease(ctx, r)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var accepted, rejected []int
	for i, r := range results {
		if r.Allowed {
			accepted = append(accepted, i)
		} else {
			rejected = append(rejected, i)
		}
	}
	if len(accepted) != 2 {
		t.Fatalf("admitted %d", len(accepted))
	}
	assertLease := func(r model.WirelessLeaseRequest, want bool) model.WirelessLeaseResult {
		t.Helper()
		result, err := db.WirelessLease(ctx, r)
		if err != nil || result.Allowed != want {
			t.Fatalf("admission %#v: %+v %v", r, result, err)
		}
		return result
	}
	first := accepted[0]
	r := requests[first]
	r.Account = "ALICE"
	roam := assertLease(r, true)
	assertLease(model.WirelessLeaseRequest{MAC: r.MAC, Token: results[first].Token}, true)
	assertLease(requests[rejected[0]], false)
	assertLease(model.WirelessLeaseRequest{MAC: r.MAC, Token: roam.Token}, true)
	assertLease(requests[rejected[0]], true)
	_, err = db.pool.Exec(ctx, "UPDATE wireless_device_leases SET expires=now()-interval '1 minute'")
	if err != nil {
		t.Fatal(err)
	}
	assertLease(requests[rejected[1]], true)
}
