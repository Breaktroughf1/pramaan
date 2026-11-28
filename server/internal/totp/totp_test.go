package totp

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B.
func TestRFC6238Vectors(t *testing.T) {
	seeds := map[string][]byte{
		"SHA1":   []byte("12345678901234567890"),
		"SHA256": []byte("12345678901234567890123456789012"),
		"SHA512": []byte(strings.Repeat("1234567890", 6) + "1234"),
	}
	cases := []struct {
		t    int64
		alg  string
		want string
	}{
		{59, "SHA1", "94287082"}, {59, "SHA256", "46119246"}, {59, "SHA512", "90693936"},
		{1111111109, "SHA1", "07081804"}, {1111111109, "SHA256", "68084774"}, {1111111109, "SHA512", "25091201"},
		{1111111111, "SHA1", "14050471"}, {1234567890, "SHA1", "89005924"},
		{2000000000, "SHA1", "69279037"}, {20000000000, "SHA1", "65353130"},
		{20000000000, "SHA256", "77737706"}, {20000000000, "SHA512", "47863826"},
	}
	for _, c := range cases {
		cfg := Config{Algorithm: c.alg, Digits: 8, Period: 30}
		got, err := Code(seeds[c.alg], uint64(c.t/30), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s t=%d: got %s want %s", c.alg, c.t, got, c.want)
		}
	}
}

func TestVerifyWindowAndReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	step := now.Unix() / 30
	prev, _ := Code(secret, uint64(step-1), Default)
	cur, _ := Code(secret, uint64(step), Default)
	old, _ := Code(secret, uint64(step-3), Default)

	s, err := Verify(secret, prev, now, 0, Default)
	if err != nil || s != step-1 {
		t.Fatalf("previous step within skew: %v", err)
	}
	if _, err := Verify(secret, prev, now, s, Default); err == nil {
		t.Error("replay of the same code accepted")
	}
	if s2, err := Verify(secret, cur, now, s, Default); err != nil || s2 != step {
		t.Errorf("next code rejected: %v", err)
	}
	if _, err := Verify(secret, old, now, 0, Default); err == nil {
		t.Error("code outside the window accepted")
	}
	if _, err := Verify(secret, "12345", now, 0, Default); err == nil {
		t.Error("wrong length accepted")
	}
}

func TestURI(t *testing.T) {
	u := URI("Demo Bank", "user-1", []byte("12345678901234567890"), Default)
	if !strings.HasPrefix(u, "otpauth://totp/Demo%20Bank:user-1?") || !strings.Contains(u, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") {
		t.Errorf("uri: %s", u)
	}
}
