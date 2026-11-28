// Package webauthn verifies passkey registrations and assertions
// (W3C WebAuthn Level 2/3) for a relying party.
//
// Attestation statements are not required: passkey providers return
// "none" in practice, and synced passkeys cannot carry device attestation.
// The authenticator data, origin, challenge, user-verification flag and
// signature counter are always verified.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/BreaktroughF1/pramaan/server/internal/cbor"
)

// RP is relying-party configuration.
type RP struct {
	ID      string   // e.g. "demobank.in"
	Origins []string // e.g. "https://demobank.in", "android:apk-key-hash:<b64url sha256>"
}

// Credential is a stored passkey.
type Credential struct {
	ID         []byte `json:"id"`
	PublicKey  []byte `json:"publicKey"` // SPKI DER
	Alg        int64  `json:"alg"`
	SignCount  uint32 `json:"signCount"`
	UV         bool   `json:"uvAtRegistration"`
	BackupElig bool   `json:"backupEligible"`
	AAGUID     []byte `json:"aaguid"`
}

// Flags in authenticator data.
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
	flagED = 0x80
)

// COSE algorithms.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (rp RP) checkClientData(raw []byte, typ string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("webauthn: clientDataJSON: %w", err)
	}
	if cd.Type != typ {
		return fmt.Errorf("webauthn: clientData type %q, want %q", cd.Type, typ)
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return errors.New("webauthn: challenge mismatch")
	}
	if !slices.Contains(rp.Origins, cd.Origin) {
		return fmt.Errorf("webauthn: origin %q is not allowed", cd.Origin)
	}
	if cd.CrossOrigin {
		return errors.New("webauthn: cross-origin ceremonies are not allowed")
	}
	return nil
}

type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	aaguid    []byte
	credID    []byte
	coseKey   cbor.Map
}

func parseAuthData(b []byte, wantAT bool) (*authData, error) {
	if len(b) < 37 {
		return nil, errors.New("webauthn: authenticator data too short")
	}
	ad := &authData{rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.flags&flagAT != 0 {
		if len(rest) < 18 {
			return nil, errors.New("webauthn: attested credential data too short")
		}
		ad.aaguid = rest[:16]
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		if n == 0 || n > 1023 || len(rest) < 18+n {
			return nil, errors.New("webauthn: bad credential ID length")
		}
		ad.credID = rest[18 : 18+n]
		key, r, err := cbor.Decode(rest[18+n:])
		if err != nil {
			return nil, fmt.Errorf("webauthn: credential public key: %w", err)
		}
		m, ok := key.(cbor.Map)
		if !ok {
			return nil, errors.New("webauthn: credential public key is not a map")
		}
		ad.coseKey = m
		rest = r
	} else if wantAT {
		return nil, errors.New("webauthn: registration without attested credential data")
	}
	if ad.flags&flagED != 0 {
		if _, r, err := cbor.Decode(rest); err == nil {
			rest = r
		} else {
			return nil, fmt.Errorf("webauthn: extensions: %w", err)
		}
	}
	if len(rest) != 0 {
		return nil, errors.New("webauthn: trailing bytes in authenticator data")
	}
	return ad, nil
}

func (rp RP) checkRPID(h []byte) error {
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(h, want[:]) != 1 {
		return errors.New("webauthn: rpIdHash does not match the relying party")
	}
	return nil
}

func coseToKey(m cbor.Map) (crypto.PublicKey, int64, error) {
	kty, _ := m.Int(int64(1))
	alg, _ := m.Int(int64(3))
	switch {
	case kty == 2 && alg == AlgES256:
		crv, _ := m.Int(int64(-1))
		x, ok1 := m.Bytes(int64(-2))
		y, ok2 := m.Bytes(int64(-3))
		if crv != 1 || !ok1 || !ok2 || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("webauthn: bad EC2 key")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if _, err := pub.ECDH(); err != nil {
			return nil, 0, errors.New("webauthn: EC point not on curve")
		}
		return pub, alg, nil
	case kty == 1 && alg == AlgEdDSA:
		crv, _ := m.Int(int64(-1))
		x, ok := m.Bytes(int64(-2))
		if crv != 6 || !ok || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("webauthn: bad OKP key")
		}
		return ed25519.PublicKey(x), alg, nil
	case kty == 3 && alg == AlgRS256:
		n, ok1 := m.Bytes(int64(-1))
		e, ok2 := m.Bytes(int64(-2))
		if !ok1 || !ok2 || len(e) > 4 {
			return nil, 0, errors.New("webauthn: bad RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, 0, errors.New("webauthn: RSA key below 2048 bits")
		}
		return pub, alg, nil
	}
	return nil, 0, fmt.Errorf("webauthn: unsupported key type %d / algorithm %d", kty, alg)
}

// Registration is a navigator.credentials.create() response.
type Registration struct {
	ClientDataJSON    []byte
	AttestationObject []byte
}

// VerifyRegistration validates a new passkey and returns it for storage.
func (rp RP) VerifyRegistration(r Registration, challenge []byte, requireUV bool) (*Credential, error) {
	if err := rp.checkClientData(r.ClientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	obj, err := cbor.DecodeAll(r.AttestationObject)
	if err != nil {
		return nil, fmt.Errorf("webauthn: attestationObject: %w", err)
	}
	m, ok := obj.(cbor.Map)
	if !ok {
		return nil, errors.New("webauthn: attestationObject is not a map")
	}
	raw, ok := m.Bytes("authData")
	if !ok {
		return nil, errors.New("webauthn: missing authData")
	}
	ad, err := parseAuthData(raw, true)
	if err != nil {
		return nil, err
	}
	if err := rp.checkRPID(ad.rpIDHash); err != nil {
		return nil, err
	}
	if ad.flags&flagUP == 0 {
		return nil, errors.New("webauthn: user presence flag not set")
	}
	if requireUV && ad.flags&flagUV == 0 {
		return nil, errors.New("webauthn: user verification required")
	}
	if ad.flags&flagBS != 0 && ad.flags&flagBE == 0 {
		return nil, errors.New("webauthn: invalid backup flags")
	}
	pub, alg, err := coseToKey(ad.coseKey)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &Credential{ID: bytes.Clone(ad.credID), PublicKey: spki, Alg: alg, SignCount: ad.signCount,
		UV: ad.flags&flagUV != 0, BackupElig: ad.flags&flagBE != 0, AAGUID: bytes.Clone(ad.aaguid)}, nil
}

// Assertion is a navigator.credentials.get() response.
type Assertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// AssertionResult reports what an assertion proved.
type AssertionResult struct {
	UserVerified bool
	NewSignCount uint32
}

// ErrCloned means the signature counter went backwards.
var ErrCloned = errors.New("webauthn: signature counter did not increase (possible cloned authenticator)")

// VerifyAssertion checks an assertion against a stored credential.
func (rp RP) VerifyAssertion(a Assertion, cred *Credential, challenge []byte, requireUV bool) (*AssertionResult, error) {
	if !bytes.Equal(a.CredentialID, cred.ID) {
		return nil, errors.New("webauthn: credential ID mismatch")
	}
	if err := rp.checkClientData(a.ClientDataJSON, "webauthn.get", challenge); err != nil {
		return nil, err
	}
	ad, err := parseAuthData(a.AuthenticatorData, false)
	if err != nil {
		return nil, err
	}
	if err := rp.checkRPID(ad.rpIDHash); err != nil {
		return nil, err
	}
	if ad.flags&flagUP == 0 {
		return nil, errors.New("webauthn: user presence flag not set")
	}
	if requireUV && ad.flags&flagUV == 0 {
		return nil, errors.New("webauthn: user verification required")
	}
	pub, err := x509.ParsePKIXPublicKey(cred.PublicKey)
	if err != nil {
		return nil, err
	}
	cdh := sha256.Sum256(a.ClientDataJSON)
	signed := append(bytes.Clone(a.AuthenticatorData), cdh[:]...)
	switch cred.Alg {
	case AlgES256:
		d := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], a.Signature) {
			return nil, errors.New("webauthn: bad signature")
		}
	case AlgEdDSA:
		if !ed25519.Verify(pub.(ed25519.PublicKey), signed, a.Signature) {
			return nil, errors.New("webauthn: bad signature")
		}
	case AlgRS256:
		d := sha256.Sum256(signed)
		if rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, d[:], a.Signature) != nil {
			return nil, errors.New("webauthn: bad signature")
		}
	default:
		return nil, errors.New("webauthn: unsupported algorithm")
	}
	if (ad.signCount != 0 || cred.SignCount != 0) && ad.signCount <= cred.SignCount {
		return nil, ErrCloned
	}
	return &AssertionResult{UserVerified: ad.flags&flagUV != 0, NewSignCount: ad.signCount}, nil
}
