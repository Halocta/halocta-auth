// Package identity implements the local credential provider: argon2id
// password hashing (PHC string format) and verification against the user
// table carried in a snapshot.
package identity

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"halocta/internal/model"
)

// Params are the argon2id parameters from docs/design.md section 4.2:
// 64 MiB, 3 passes, 4 lanes. Tests may lower them; production configuration
// must not.
type Params struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	SaltLen uint32
	KeyLen  uint32
}

var DefaultParams = Params{Memory: 64 * 1024, Time: 3, Threads: 4, SaltLen: 16, KeyLen: 32}

// Hash derives an argon2id PHC string for password.
func Hash(password string) (string, error) { return HashWith(DefaultParams, password) }

// HashWith is Hash with explicit parameters.
func HashWith(p Params, password string) (string, error) {
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("identity: salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify reports whether password matches the PHC hash. A malformed hash or
// unsupported algorithm is a failed verification, never an error: callers
// must not distinguish hash corruption from wrong passwords.
func Verify(hash, password string) bool {
	ok, _ := VerifyWithParams(hash, password)
	return ok
}

// VerifyWithParams is Verify, also reporting the parameters the hash was
// created with — the hook for lazy migration to the current defaults.
func VerifyWithParams(hash, password string) (bool, Params) {
	p, salt, want, err := decodePHC(hash)
	if err != nil {
		return false, Params{}
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, p
}

// costMatches reports whether two parameter sets carry the same cost.
// Salt and key lengths are not encoded in PHC strings, so they are not
// compared — only the work factors matter for migration.
func costMatches(p, target Params) bool {
	return p.Memory == target.Memory && p.Time == target.Time && p.Threads == target.Threads
}

// verifySlots bounds how many argon2id verifications run at the same time.
// Each verification touches 64 MiB, so unbounded concurrency under a login
// storm turns into memory-bandwidth thrash: throughput stays the same but
// tail latency and RSS explode (128 in-flight × 64 MiB). A small gate keeps
// every verification at full speed and caps memory at slots × 64 MiB.
func verifySlots() int {
	if v := os.Getenv("HALOCTA_VERIFY_CONCURRENCY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			return n
		}
	}
	n := runtime.GOMAXPROCS(0) / int(DefaultParams.Threads)
	if n < 2 {
		n = 2
	}
	if n > 8 {
		n = 8
	}
	return n
}

func decodePHC(hash string) (Params, []byte, []byte, error) {
	parts := strings.Split(hash, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, fmt.Errorf("identity: not an argon2id PHC string")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Params{}, nil, nil, fmt.Errorf("identity: unsupported argon2 version")
	}
	p := Params{}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, fmt.Errorf("identity: bad params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Params{}, nil, nil, fmt.Errorf("identity: bad salt: %w", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Params{}, nil, nil, fmt.Errorf("identity: bad key: %w", err)
	}
	return p, salt, key, nil
}

// Local is the in-memory local identity provider over a snapshot's users.
type Local struct {
	users  map[string]model.User
	slots  chan struct{}
	rehash func(username, oldHash, newHash string)
}

// NewLocal indexes users by username.
func NewLocal(users []model.User) *Local {
	m := make(map[string]model.User, len(users))
	for _, u := range users {
		m[u.Username] = u
	}
	return &Local{users: m, slots: make(chan struct{}, verifySlots())}
}

// SetRehash wires the lazy migration hook: after a successful verification
// whose hash uses outdated parameters, VerifyPassword re-derives the hash
// with the current defaults in the background and hands both hashes to this
// callback (compare-and-swap against the old one). nil disables migration.
func (l *Local) SetRehash(fn func(username, oldHash, newHash string)) {
	l.rehash = fn
}

// Lookup returns the user record.
func (l *Local) Lookup(username string) (model.User, bool) {
	u, ok := l.users[username]
	u.Disabled = model.AccessBlocked(u.Disabled, u.ExpiresAt)
	return u, ok
}

// VerifyPassword authenticates a user. Disabled accounts and unknown users
// both fail without revealing which.
func (l *Local) VerifyPassword(username, password string) bool {
	u, ok := l.Lookup(username)
	if !ok || u.Disabled {
		return false
	}
	l.slots <- struct{}{}
	ok, params := VerifyWithParams(u.Hash, password)
	<-l.slots
	if ok && !costMatches(params, DefaultParams) && l.rehash != nil {
		// Migrate in the background: derive with the current defaults and
		// swap the stored hash only if it still matches what was verified.
		go func() {
			newHash, err := Hash(password)
			if err != nil {
				return
			}
			l.rehash(username, u.Hash, newHash)
		}()
	}
	return ok
}
