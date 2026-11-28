// Package attest verifies that a device signing key lives in secure hardware
// on a genuine device running the genuine app.
//
// Supported formats:
//
//   - "android-key": Android Key Attestation certificate chain (KeyMint/
//     Keymaster), verified to operator-configured Google roots.
//   - "apple-appattest": Apple App Attest attestation object. App Attest
//     attests its own key; the Secure Enclave signing key is bound to it by
//     hashing the signing key's SPKI into clientDataHash (see ClientDataHash).
//   - "none": accepted only when explicitly allowed (development, or a
//     low-assurance tier); the result is marked unattested.
package attest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Security levels.
const (
	LevelStrongBox     = "strongbox"
	LevelTEE           = "tee"
	LevelSecureEnclave = "secure-enclave"
	LevelUnattested    = "unattested"
)

// Request is a device registration to verify.
type Request struct {
	Format            string   `json:"format"`
	Challenge         []byte   `json:"-"`
	SPKI              []byte   `json:"-"` // DER SubjectPublicKeyInfo of the signing key
	CertChain         [][]byte `json:"-"` // android-key: leaf first
	AttestationObject []byte   `json:"-"` // apple-appattest
	KeyID             []byte   `json:"-"` // apple-appattest key identifier
}

// Result is what attestation proved.
type Result struct {
	Format        string `json:"format"`
	SecurityLevel string `json:"securityLevel"`
	// UserAuthBound is true when hardware attests that every use of the key
	// requires user authentication (biometric or device credential).
	UserAuthBound bool             `json:"userAuthBound"`
	BiometricOnly bool             `json:"biometricOnly"`
	VerifiedBoot  bool             `json:"verifiedBoot"`
	AppID         string           `json:"appId,omitempty"`
	Environment   string           `json:"environment,omitempty"` // apple: production / development
	PublicKey     crypto.PublicKey `json:"-"`
}

// Verifier holds trust roots and app identity policy.
type Verifier struct {
	AndroidRoots          *x509.CertPool
	AndroidPackages       []string // allowed package names
	AndroidSigners        []string // allowed signing-cert SHA-256 digests (hex); empty = any
	AndroidRevoked        map[string]bool
	RequireStrongBox      bool
	RequireVerifiedBoot   bool
	AppleRoots            *x509.CertPool
	AppleAppIDs           []string // TEAMID.bundle.id
	AllowAppleDevelopment bool
	AllowNone             bool
	Now                   func() time.Time
}

// Errors.
var (
	ErrUnsupported = errors.New("attest: unsupported or disabled attestation format")
	ErrChallenge   = errors.New("attest: challenge mismatch")
)

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks a registration.
func (v *Verifier) Verify(r Request) (*Result, error) {
	pub, err := x509.ParsePKIXPublicKey(r.SPKI)
	if err != nil {
		return nil, fmt.Errorf("attest: signing key: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("attest: signing key must be ECDSA P-256")
	}
	var res *Result
	switch r.Format {
	case "android-key":
		if v.AndroidRoots == nil {
			return nil, fmt.Errorf("%w: no Android attestation roots configured", ErrUnsupported)
		}
		res, err = v.android(r)
	case "apple-appattest":
		if v.AppleRoots == nil {
			return nil, fmt.Errorf("%w: no Apple App Attest root configured", ErrUnsupported)
		}
		res, err = v.apple(r)
	case "none":
		if !v.AllowNone {
			return nil, fmt.Errorf("%w: unattested keys are not allowed", ErrUnsupported)
		}
		res = &Result{Format: "none", SecurityLevel: LevelUnattested}
	default:
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, err
	}
	res.PublicKey = ec
	return res, nil
}

// ClientDataHash is what the iOS client must pass to attestKey: it binds the
// server challenge and the Secure Enclave signing key to the App Attest key.
func ClientDataHash(challenge, spki []byte) []byte {
	h := sha256.New()
	h.Write([]byte("pramaan-appattest-v1"))
	h.Write(challenge)
	h.Write(spki)
	return h.Sum(nil)
}

// LoadPool reads PEM certificates from path.
func LoadPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	n := 0
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return pool, nil
}

// LoadAndroidRevocations reads Google's attestation status list JSON
// (https://android.googleapis.com/attestation/status) saved to a file.
func LoadAndroidRevocations(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Entries map[string]struct {
			Status string `json:"status"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	out := map[string]bool{}
	for serial, e := range doc.Entries {
		if strings.EqualFold(e.Status, "REVOKED") || strings.EqualFold(e.Status, "SUSPENDED") {
			out[strings.ToLower(strings.TrimLeft(serial, "0"))] = true
		}
	}
	return out, nil
}

func serialKey(c *x509.Certificate) string {
	return strings.TrimLeft(hex.EncodeToString(c.SerialNumber.Bytes()), "0")
}

func verifyChain(chain [][]byte, roots *x509.CertPool, now time.Time) ([]*x509.Certificate, error) {
	if len(chain) < 2 || len(chain) > 10 {
		return nil, errors.New("attest: certificate chain must have 2-10 certificates")
	}
	certs := make([]*x509.Certificate, len(chain))
	inter := x509.NewCertPool()
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("attest: certificate %d: %w", i, err)
		}
		certs[i] = c
		if i > 0 {
			inter.AddCert(c)
		}
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("attest: chain does not verify to a trusted root: %w", err)
	}
	return certs, nil
}
