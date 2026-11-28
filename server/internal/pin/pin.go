// Package pin stores and verifies server-side MPINs (a knowledge factor).
//
// A short numeric PIN can always be brute-forced offline, so its real
// protection is the server-enforced attempt limit with escalating lockout.
// The hash slows offline guessing if the store leaks; it is not a substitute
// for the lockout.
package pin

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Iterations follows OWASP's 2023 guidance for PBKDF2-HMAC-SHA256.
const Iterations = 600_000

// Errors.
var (
	ErrWeak    = errors.New("pin: too easy to guess")
	ErrFormat  = errors.New("pin: must be 4 to 12 digits")
	ErrInvalid = errors.New("pin: incorrect")
	ErrLocked  = errors.New("pin: locked after too many failed attempts")
)

// State is what the store keeps per user.
type State struct {
	Hash        string    `json:"hash"`
	Failures    int       `json:"failures"`
	LockedUntil time.Time `json:"lockedUntil,omitempty"`
	Lockouts    int       `json:"lockouts"`
}

// Policy controls lockout.
type Policy struct {
	MaxFailures int           // failures before a lockout
	BaseLockout time.Duration // first lockout; doubles each time
	MaxLockout  time.Duration
}

// DefaultPolicy allows 5 attempts, then 30 min, 1 h, 2 h ... capped at 24 h.
var DefaultPolicy = Policy{MaxFailures: 5, BaseLockout: 30 * time.Minute, MaxLockout: 24 * time.Hour}

// CheckStrength rejects malformed and trivially guessable PINs.
func CheckStrength(p string) error {
	if len(p) < 4 || len(p) > 12 {
		return ErrFormat
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return ErrFormat
		}
	}
	same, up, down := true, true, true
	for i := 1; i < len(p); i++ {
		d := int(p[i]) - int(p[i-1])
		same = same && d == 0
		up = up && (d == 1 || d == -9)
		down = down && (d == -1 || d == 9)
	}
	if same || up || down {
		return ErrWeak
	}
	if len(p)%2 == 0 && p[:len(p)/2] == p[len(p)/2:] { // 1212, 123123
		return ErrWeak
	}
	common := map[string]bool{"1004": true, "2000": true, "6969": true, "1122": true, "1313": true, "4321": true, "2580": true, "0852": true, "112233": true, "121212": true, "696969": true, "159753": true}
	if common[p] {
		return ErrWeak
	}
	return nil
}

// Hash derives a storable hash.
func Hash(p string) (string, error) {
	if err := CheckStrength(p); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, p, salt, Iterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", Iterations, enc(salt), enc(dk)), nil
}

func compare(stored, p string) (bool, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false, errors.New("pin: unknown hash format")
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 100_000 {
		return false, errors.New("pin: bad iteration count")
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false, errors.New("pin: corrupt hash")
	}
	dk, err := pbkdf2.Key(sha256.New, p, salt, iter, len(want))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(dk, want) == 1, nil
}

// Verify checks p and updates st (persist it whatever the result).
func Verify(st *State, p string, now time.Time, pol Policy) error {
	if now.Before(st.LockedUntil) {
		return ErrLocked
	}
	ok, err := compare(st.Hash, p)
	if err != nil {
		return err
	}
	if ok {
		st.Failures = 0
		st.LockedUntil = time.Time{}
		return nil
	}
	st.Failures++
	if st.Failures >= pol.MaxFailures {
		d := pol.BaseLockout << st.Lockouts
		if d <= 0 || d > pol.MaxLockout {
			d = pol.MaxLockout
		}
		st.LockedUntil = now.Add(d)
		st.Failures = 0
		st.Lockouts++
		return ErrLocked
	}
	return ErrInvalid
}
