// Package attesttest builds synthetic Android Key Attestation chains for
// tests. It must never be used outside tests.
package attesttest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/attest"
)

// Android is a fake attesting device and its root of trust.
type Android struct {
	RootPEM []byte
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
}

// NewAndroid creates a fake "Google" root.
func NewAndroid() *Android {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Attestation Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	return &Android{RootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), root: cert, rootKey: key}
}

// Device is an attested key.
type Device struct {
	Key   *ecdsa.PrivateKey
	SPKI  []byte
	Chain [][]byte
}

func explicit(tag int, inner []byte) []byte {
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner})
	return b
}

func seq(parts ...[]byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(parts, nil)}
}

func m(v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Attest creates a TEE-backed, biometric-bound P-256 key for pkg.
func (a *Android) Attest(challenge []byte, pkg string, signerDigest []byte) *Device {
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	purpose, _ := asn1.MarshalWithParams([]int{2}, "set")
	rot := m(struct {
		Key    []byte
		Locked bool
		State  asn1.Enumerated
		Hash   []byte
	}{make([]byte, 32), true, 0, make([]byte, 32)})
	app := m(struct {
		Pkgs []struct {
			Name    []byte
			Version int64
		} `asn1:"set"`
		Sigs [][]byte `asn1:"set"`
	}{Pkgs: []struct {
		Name    []byte
		Version int64
	}{{[]byte(pkg), 1}}, Sigs: [][]byte{signerDigest}})
	hw := seq(explicit(1, purpose), explicit(2, m(3)), explicit(10, m(1)), explicit(504, m(2)), explicit(704, rot))
	sw := seq(explicit(709, m(app)))
	kd := m(struct {
		V1        int
		L1        asn1.Enumerated
		V2        int
		L2        asn1.Enumerated
		Challenge []byte
		Unique    []byte
		SW, HW    asn1.RawValue
	}{300, asn1.Enumerated(1), 300, asn1.Enumerated(1), challenge, []byte{}, sw, hw})
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: attest.OIDKeyDescription, Value: kd}}}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, a.root, &dev.PublicKey, a.rootKey)
	if err != nil {
		panic(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&dev.PublicKey)
	return &Device{Key: dev, SPKI: spki, Chain: [][]byte{leaf, a.root.Raw}}
}
