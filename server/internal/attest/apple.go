package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/BreaktroughF1/pramaan/server/internal/cbor"
)

// OIDAppleNonce is the App Attest nonce extension.
var OIDAppleNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

var (
	aaguidProd = append([]byte("appattest"), make([]byte, 7)...)
	aaguidDev  = []byte("appattestdevelop")
)

type appleNonce struct {
	Nonce []byte `asn1:"explicit,tag:1"`
}

func (v *Verifier) apple(r Request) (*Result, error) {
	obj, err := cbor.DecodeAll(r.AttestationObject)
	if err != nil {
		return nil, fmt.Errorf("attest: attestation object: %w", err)
	}
	m, ok := obj.(cbor.Map)
	if !ok {
		return nil, errors.New("attest: attestation object is not a map")
	}
	if f, _ := m.Str("fmt"); f != "apple-appattest" {
		return nil, fmt.Errorf("attest: unexpected fmt %q", f)
	}
	stmt, ok := m["attStmt"].(cbor.Map)
	if !ok {
		return nil, errors.New("attest: missing attStmt")
	}
	authData, ok := m.Bytes("authData")
	if !ok || len(authData) < 37+16+2 {
		return nil, errors.New("attest: missing or short authData")
	}
	x5c, ok := stmt["x5c"].([]any)
	if !ok || len(x5c) < 2 {
		return nil, errors.New("attest: x5c must hold leaf and intermediate")
	}
	chain := make([][]byte, len(x5c))
	for i, c := range x5c {
		b, ok := c.([]byte)
		if !ok {
			return nil, errors.New("attest: x5c entries must be byte strings")
		}
		chain[i] = b
	}
	certs, err := verifyChain(chain, v.AppleRoots, v.now())
	if err != nil {
		return nil, err
	}
	leaf := certs[0]

	cdh := ClientDataHash(r.Challenge, r.SPKI)
	want := sha256.Sum256(append(append([]byte{}, authData...), cdh...))
	var ext []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(OIDAppleNonce) {
			ext = e.Value
		}
	}
	var n appleNonce
	if ext == nil {
		return nil, errors.New("attest: leaf has no App Attest nonce extension")
	}
	if _, err := asn1.Unmarshal(ext, &n); err != nil {
		return nil, fmt.Errorf("attest: nonce extension: %w", err)
	}
	if subtle.ConstantTimeCompare(n.Nonce, want[:]) != 1 {
		return nil, ErrChallenge
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("attest: App Attest key must be P-256")
	}
	point, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	keyHash := sha256.Sum256(point.Bytes())
	if !bytes.Equal(keyHash[:], r.KeyID) {
		return nil, errors.New("attest: key identifier does not match the attested key")
	}

	rpIDHash := authData[:32]
	appID := ""
	for _, id := range v.AppleAppIDs {
		h := sha256.Sum256([]byte(id))
		if bytes.Equal(h[:], rpIDHash) {
			appID = id
		}
	}
	if appID == "" {
		return nil, errors.New("attest: app identity (Team ID + bundle ID) is not allowed")
	}
	if counter := binary.BigEndian.Uint32(authData[33:37]); counter != 0 {
		return nil, errors.New("attest: attestation counter must be 0")
	}
	aaguid := authData[37:53]
	env := ""
	switch {
	case bytes.Equal(aaguid, aaguidProd):
		env = "production"
	case bytes.Equal(aaguid, aaguidDev):
		env = "development"
		if !v.AllowAppleDevelopment {
			return nil, errors.New("attest: development App Attest environment is not allowed")
		}
	default:
		return nil, errors.New("attest: unexpected aaguid")
	}
	credLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if len(authData) < 55+credLen || !bytes.Equal(authData[55:55+credLen], r.KeyID) {
		return nil, errors.New("attest: credential ID does not match the key identifier")
	}
	return &Result{Format: "apple-appattest", SecurityLevel: LevelSecureEnclave, AppID: appID, Environment: env,
		// App Attest does not attest the signing key's access control, so
		// biometric binding on iOS is device-asserted, not attested.
		UserAuthBound: false}, nil
}
