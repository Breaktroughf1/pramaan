package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type ca struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	der  []byte
}

func newCA(name string, parent *ca) *ca {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	signer, issuer := key, tmpl
	if parent != nil {
		signer, issuer = parent.key, parent.cert
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer))
	return &ca{key: key, cert: must(x509.ParseCertificate(der)), der: der}
}

func leafCert(parent *ca, pub *ecdsa.PublicKey, serial int64, ext pkix.Extension) []byte {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), ExtraExtensions: []pkix.Extension{ext}}
	return must(x509.CreateCertificate(rand.Reader, tmpl, parent.cert, pub, parent.key))
}

func explicit(tag int, inner []byte) []byte {
	return must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner}))
}

func seq(parts ...[]byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(parts, nil)}
}

type androidOpts struct {
	level        int
	noAuth       bool
	userAuth     int
	bootState    int
	locked       bool
	pkg          string
	signerDigest []byte
	authTimeout  int64
	kmLevel      *int
}

func buildKeyDescription(challenge []byte, o androidOpts) pkix.Extension {
	hw := [][]byte{
		explicit(tagPurpose, must(asn1.MarshalWithParams([]int{purposeSign}, "set"))),
		explicit(tagAlgorithm, must(asn1.Marshal(algEC))),
		explicit(tagECCurve, must(asn1.Marshal(curveP256))),
	}
	if o.noAuth {
		hw = append(hw, explicit(tagNoAuth, []byte{0x05, 0x00}))
	}
	if o.userAuth != 0 {
		hw = append(hw, explicit(tagUserAuth, must(asn1.Marshal(o.userAuth))))
	}
	if o.authTimeout != 0 {
		hw = append(hw, explicit(tagAuthTimeout, must(asn1.Marshal(o.authTimeout))))
	}
	km := o.level
	if o.kmLevel != nil {
		km = *o.kmLevel
	}
	hw = append(hw, explicit(tagRootOfTrust, must(asn1.Marshal(rootOfTrust{VerifiedBootKey: make([]byte, 32),
		DeviceLocked: o.locked, VerifiedBootState: asn1.Enumerated(o.bootState), VerifiedBootHash: make([]byte, 32)}))))
	app := must(asn1.Marshal(applicationID{PackageInfos: []packageInfo{{PackageName: []byte(o.pkg), Version: 42}},
		SignatureDigests: [][]byte{o.signerDigest}}))
	sw := [][]byte{explicit(tagAppID, must(asn1.Marshal(app)))}
	kd := keyDescription{AttestationVersion: 300, AttestationSecurityLevel: asn1.Enumerated(o.level), KeymasterVersion: 300,
		KeymasterSecurityLevel: asn1.Enumerated(km), AttestationChallenge: challenge, UniqueID: []byte{},
		SoftwareEnforced: seq(sw...), TeeEnforced: seq(hw...)}
	return pkix.Extension{Id: OIDKeyDescription, Value: must(asn1.Marshal(kd))}
}

var signer = sha256.Sum256([]byte("release signing cert"))

func goodOpts() androidOpts {
	return androidOpts{level: secTEE, userAuth: authBiometric, bootState: bootVerified, locked: true,
		pkg: "in.demobank.app", signerDigest: signer[:]}
}

type androidFixture struct {
	root  *ca
	req   Request
	ver   *Verifier
	inter *ca
	dev   *ecdsa.PrivateKey
}

func newAndroid(t *testing.T, o androidOpts) androidFixture {
	t.Helper()
	root := newCA("Test Google Root", nil)
	inter := newCA("Test Intermediate", root)
	dev := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	challenge := []byte("server-challenge-0123456789abcdef")
	leaf := leafCert(inter, &dev.PublicKey, 7, buildKeyDescription(challenge, o))
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	return androidFixture{root: root, inter: inter, dev: dev,
		req: Request{Format: "android-key", Challenge: challenge, SPKI: must(x509.MarshalPKIXPublicKey(&dev.PublicKey)),
			CertChain: [][]byte{leaf, inter.der, root.der}},
		ver: &Verifier{AndroidRoots: pool, AndroidPackages: []string{"in.demobank.app"},
			AndroidSigners: []string{SignerDigest([]byte("release signing cert"))}, Now: func() time.Time { return now }}}
}

func TestAndroidHappyPath(t *testing.T) {
	f := newAndroid(t, goodOpts())
	res, err := f.ver.Verify(f.req)
	if err != nil {
		t.Fatal(err)
	}
	if res.SecurityLevel != LevelTEE || !res.UserAuthBound || !res.BiometricOnly || !res.VerifiedBoot || res.AppID != "in.demobank.app" {
		t.Errorf("result: %+v", res)
	}
}

func TestAndroidRejections(t *testing.T) {
	cases := map[string]struct {
		opts   func(*androidOpts)
		mutate func(*androidFixture)
		want   string
	}{
		"software key":    {opts: func(o *androidOpts) { o.level = secSoftware }, want: "software-backed"},
		"wrong package":   {opts: func(o *androidOpts) { o.pkg = "com.evil.clone" }, want: "not allowed"},
		"repackaged":      {opts: func(o *androidOpts) { o.signerDigest = make([]byte, 32) }, want: "repackaged"},
		"wrong challenge": {mutate: func(f *androidFixture) { f.req.Challenge = []byte("replayed") }, want: "challenge"},
		"swapped key": {mutate: func(f *androidFixture) {
			k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
			f.req.SPKI = must(x509.MarshalPKIXPublicKey(&k.PublicKey))
		}, want: "not the submitted"},
		"untrusted root": {mutate: func(f *androidFixture) {
			p := x509.NewCertPool()
			p.AddCert(newCA("Other", nil).cert)
			f.ver.AndroidRoots = p
		}, want: "trusted root"},
		"revoked":             {mutate: func(f *androidFixture) { f.ver.AndroidRevoked = map[string]bool{"7": true} }, want: "revoked"},
		"unlocked bootloader": {opts: func(o *androidOpts) { o.locked = false; o.bootState = 2 }, mutate: func(f *androidFixture) { f.ver.RequireVerifiedBoot = true }, want: "bootloader"},
		"strongbox required":  {mutate: func(f *androidFixture) { f.ver.RequireStrongBox = true }, want: "StrongBox"},
		"chain too short":     {mutate: func(f *androidFixture) { f.req.CertChain = f.req.CertChain[:1] }, want: "2-10"},
	}
	for name, c := range cases {
		o := goodOpts()
		if c.opts != nil {
			c.opts(&o)
		}
		f := newAndroid(t, o)
		if c.mutate != nil {
			c.mutate(&f)
		}
		_, err := f.ver.Verify(f.req)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, c.want)
		}
	}
}

func TestAndroidNoUserAuth(t *testing.T) {
	o := goodOpts()
	o.noAuth, o.userAuth = true, 0
	f := newAndroid(t, o)
	res, err := f.ver.Verify(f.req)
	if err != nil || res.UserAuthBound {
		t.Fatalf("key without user auth must not count as biometric-bound: %v %+v", err, res)
	}
	o = goodOpts()
	o.userAuth = authBiometric | authPassword
	f = newAndroid(t, o)
	res, _ = f.ver.Verify(f.req)
	if !res.UserAuthBound || res.BiometricOnly {
		t.Errorf("biometric-or-PIN key: %+v", res)
	}
}

func TestAndroidAuthTimeoutIsNotPerUse(t *testing.T) {
	o := goodOpts()
	o.authTimeout = 300
	f := newAndroid(t, o)
	res, err := f.ver.Verify(f.req)
	if err != nil {
		t.Fatal(err)
	}
	if res.UserAuthBound || res.BiometricOnly {
		t.Fatalf("a key usable for 300 s after one unlock must not count as user-auth-bound: %+v", res)
	}
}

func TestAndroidSoftwareKeyMintRejected(t *testing.T) {
	o := goodOpts()
	sw := secSoftware
	o.kmLevel = &sw
	f := newAndroid(t, o)
	if _, err := f.ver.Verify(f.req); err == nil || !strings.Contains(err.Error(), "software security level") {
		t.Fatalf("software KeyMint must be rejected, got %v", err)
	}
}

func TestNoneFormat(t *testing.T) {
	dev := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	req := Request{Format: "none", SPKI: must(x509.MarshalPKIXPublicKey(&dev.PublicKey))}
	if _, err := (&Verifier{}).Verify(req); err == nil {
		t.Error("none accepted without AllowNone")
	}
	res, err := (&Verifier{AllowNone: true}).Verify(req)
	if err != nil || res.SecurityLevel != LevelUnattested {
		t.Errorf("none: %v %+v", err, res)
	}
}

// --- Apple ------------------------------------------------------------------

func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func TestAppleAppAttest(t *testing.T) {
	root := newCA("Test Apple App Attestation Root CA", nil)
	inter := newCA("Test Apple App Attestation CA 1", root)
	attKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	seKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	spki := must(x509.MarshalPKIXPublicKey(&seKey.PublicKey))
	challenge := []byte("server-challenge-apple-0123456789")
	appID := "ABCDE12345.in.demobank.app"

	build := func(aaguid []byte, counter uint32, nonceOverride []byte) ([]byte, []byte) {
		point := must(attKey.PublicKey.ECDH()).Bytes()
		keyID := sha256.Sum256(point)
		rp := sha256.Sum256([]byte(appID))
		var ad bytes.Buffer
		ad.Write(rp[:])
		ad.WriteByte(0x41)
		binary.Write(&ad, binary.BigEndian, counter)
		ad.Write(aaguid)
		binary.Write(&ad, binary.BigEndian, uint16(32))
		ad.Write(keyID[:])
		ad.Write([]byte{0xa0}) // empty COSE map placeholder
		authData := ad.Bytes()
		nonce := sha256.Sum256(append(append([]byte{}, authData...), ClientDataHash(challenge, spki)...))
		n := nonce[:]
		if nonceOverride != nil {
			n = nonceOverride
		}
		ext := pkix.Extension{Id: OIDAppleNonce, Value: must(asn1.Marshal(appleNonce{Nonce: n}))}
		leaf := leafCert(inter, &attKey.PublicKey, 99, ext)
		var obj bytes.Buffer
		obj.Write([]byte{0xa3})
		obj.Write(cborText("fmt"))
		obj.Write(cborText("apple-appattest"))
		obj.Write(cborText("attStmt"))
		obj.Write([]byte{0xa2})
		obj.Write(cborText("x5c"))
		obj.Write([]byte{0x82})
		obj.Write(cborBytes(leaf))
		obj.Write(cborBytes(inter.der))
		obj.Write(cborText("receipt"))
		obj.Write(cborBytes([]byte("receipt")))
		obj.Write(cborText("authData"))
		obj.Write(cborBytes(authData))
		return obj.Bytes(), keyID[:]
	}
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	v := &Verifier{AppleRoots: pool, AppleAppIDs: []string{appID}, Now: func() time.Time { return now }}

	obj, keyID := build(aaguidProd, 0, nil)
	res, err := v.Verify(Request{Format: "apple-appattest", Challenge: challenge, SPKI: spki, AttestationObject: obj, KeyID: keyID})
	if err != nil {
		t.Fatal(err)
	}
	if res.SecurityLevel != LevelSecureEnclave || res.Environment != "production" || res.UserAuthBound {
		t.Errorf("result %+v", res)
	}

	// The signing key is bound into clientDataHash: a different SE key fails.
	other := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	if _, err := v.Verify(Request{Format: "apple-appattest", Challenge: challenge,
		SPKI: must(x509.MarshalPKIXPublicKey(&other.PublicKey)), AttestationObject: obj, KeyID: keyID}); err == nil {
		t.Error("attestation reused for a different signing key")
	}
	devObj, devID := build(aaguidDev, 0, nil)
	if _, err := v.Verify(Request{Format: "apple-appattest", Challenge: challenge, SPKI: spki, AttestationObject: devObj, KeyID: devID}); err == nil {
		t.Error("development environment accepted by default")
	}
	cObj, cID := build(aaguidProd, 3, nil)
	if _, err := v.Verify(Request{Format: "apple-appattest", Challenge: challenge, SPKI: spki, AttestationObject: cObj, KeyID: cID}); err == nil {
		t.Error("non-zero counter accepted")
	}
	v.AppleAppIDs = []string{"OTHERTEAM.in.demobank.app"}
	if _, err := v.Verify(Request{Format: "apple-appattest", Challenge: challenge, SPKI: spki, AttestationObject: obj, KeyID: keyID}); err == nil {
		t.Error("wrong app ID accepted")
	}
}
