// Package totp implements RFC 6238 time-based one-time passwords with replay
// protection.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default; HMAC-SHA1 is not affected by SHA-1 collisions
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strings"
	"time"
)

// Config describes a TOTP credential.
type Config struct {
	Algorithm string `json:"algorithm"` // SHA1, SHA256, SHA512
	Digits    int    `json:"digits"`    // 6 or 8
	Period    int64  `json:"period"`    // seconds
	Skew      int64  `json:"skew"`      // accepted steps either side
}

// Default is compatible with every authenticator app.
var Default = Config{Algorithm: "SHA1", Digits: 6, Period: 30, Skew: 1}

func (c Config) hasher() (func() hash.Hash, error) {
	switch strings.ToUpper(c.Algorithm) {
	case "", "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("totp: unsupported algorithm %q", c.Algorithm)
}

func (c Config) validate() error {
	if c.Digits != 6 && c.Digits != 8 {
		return errors.New("totp: digits must be 6 or 8")
	}
	if c.Period < 15 || c.Period > 120 {
		return errors.New("totp: period must be 15-120 seconds")
	}
	if c.Skew < 0 || c.Skew > 2 {
		return errors.New("totp: skew must be 0-2 steps")
	}
	_, err := c.hasher()
	return err
}

// NewSecret returns a random 160-bit (SHA1) or 256/512-bit secret.
func NewSecret(c Config) ([]byte, error) {
	n := 20
	switch strings.ToUpper(c.Algorithm) {
	case "SHA256":
		n = 32
	case "SHA512":
		n = 64
	}
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// Code computes the code for a counter value.
func Code(secret []byte, counter uint64, c Config) (string, error) {
	h, err := c.hasher()
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(h, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < c.Digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", c.Digits, bin%mod), nil
}

// ErrInvalid is returned for a wrong, reused or expired code.
var ErrInvalid = errors.New("totp: invalid code")

// Verify checks code at time now. lastStep is the step of the last accepted
// code (0 if none); a code at or before it is a replay. It returns the step
// to persist as the new lastStep.
func Verify(secret []byte, code string, now time.Time, lastStep int64, c Config) (int64, error) {
	if err := c.validate(); err != nil {
		return 0, err
	}
	code = strings.TrimSpace(code)
	if len(code) != c.Digits {
		return 0, ErrInvalid
	}
	step := now.Unix() / c.Period
	matched := int64(-1)
	// Check every candidate in constant time per candidate; do not exit early.
	for d := -c.Skew; d <= c.Skew; d++ {
		s := step + d
		if s < 0 {
			continue
		}
		want, err := Code(secret, uint64(s), c)
		if err != nil {
			return 0, err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && matched < 0 {
			matched = s
		}
	}
	if matched < 0 || matched <= lastStep {
		return 0, ErrInvalid
	}
	return matched, nil
}

// URI builds an otpauth:// provisioning URI for QR codes.
func URI(issuer, account string, secret []byte, c Config) string {
	q := url.Values{}
	q.Set("secret", strings.TrimRight(base32.StdEncoding.EncodeToString(secret), "="))
	q.Set("issuer", issuer)
	q.Set("algorithm", strings.ToUpper(c.Algorithm))
	q.Set("digits", fmt.Sprint(c.Digits))
	q.Set("period", fmt.Sprint(c.Period))
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}
