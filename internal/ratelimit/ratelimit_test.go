package ratelimit

import (
	"context"
	"testing"
	"time"
)

func fastCfg() Config {
	return Config{Window: 50 * time.Millisecond, MaxFailures: 3, LockTTL: 80 * time.Millisecond}
}

func TestMemoryLockout(t *testing.T) {
	l := NewMemory(fastCfg())
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if l.Locked(ctx, "alice") {
			t.Fatalf("locked after %d failures", i)
		}
		l.RecordFailure(ctx, "alice")
	}
	if !l.Locked(ctx, "alice") {
		t.Fatal("not locked after MaxFailures")
	}
	// The counter reset with the lock, so failures during the lock do not
	// extend it.
	l.RecordFailure(ctx, "alice")
	if !l.Locked(ctx, "alice") {
		t.Fatal("lock dropped while still locked")
	}
}

func TestMemoryLockExpires(t *testing.T) {
	l := NewMemory(fastCfg())
	l.now = func() time.Time { return time.Unix(1000, 0) }
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.RecordFailure(ctx, "bob")
	}
	if !l.Locked(ctx, "bob") {
		t.Fatal("not locked")
	}
	l.now = func() time.Time { return time.Unix(1000, 0).Add(81 * time.Millisecond) }
	if l.Locked(ctx, "bob") {
		t.Fatal("lock did not expire")
	}
}

func TestMemoryWindowReset(t *testing.T) {
	l := NewMemory(fastCfg())
	l.now = func() time.Time { return time.Unix(2000, 0) }
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		l.RecordFailure(ctx, "carol")
	}
	// Failures from a previous window must not count into a new one.
	l.now = func() time.Time { return time.Unix(2000, 0).Add(51 * time.Millisecond) }
	l.RecordFailure(ctx, "carol")
	if l.Locked(ctx, "carol") {
		t.Fatal("locked across windows")
	}
}

func TestMemoryUnlock(t *testing.T) {
	l := NewMemory(fastCfg())
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.RecordFailure(ctx, "dave")
	}
	l.Unlock(ctx, "dave")
	if l.Locked(ctx, "dave") {
		t.Fatal("unlock did not clear the lock")
	}
}

func TestOtherKeysUnaffected(t *testing.T) {
	l := NewMemory(fastCfg())
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.RecordFailure(ctx, "eve")
	}
	if l.Locked(ctx, "frank") {
		t.Fatal("lock leaked to another user")
	}
}
