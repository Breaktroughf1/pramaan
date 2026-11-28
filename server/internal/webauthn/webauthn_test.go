package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
)

var rp = RP{ID: "demobank.in", Origins: []string{"https://demobank.in", "android:apk-key-hash:abc"}}

type authenticator struct {
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
}

func head(major byte, n int) []byte {
	if n < 24 {
		return []byte{major<<5 | byte(n)}
	}
	return []byte{major<<5 | 24, byte(n)}
}

func coseKey(pub *ecdsa.PublicKey) []byte {
	raw, err := pub.Bytes()
	if err != nil {
		panic(err)
	}
	x, y := raw[1:33], raw[33:]
	var b bytes.Buffer
	b.Write([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21})
	b.Write(head(2, 32))
	b.Write(x)
	b.Write([]byte{0x22})
	b.Write(head(2, 32))
	b.Write(y)
	return b.Bytes()
}

func clientJSON(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": origin})
	return b
}

func (a *authenticator) authData(flags byte, withCred bool) []byte {
	rpHash := sha256.Sum256([]byte(rp.ID))
	var b bytes.Buffer
	b.Write(rpHash[:])
	b.WriteByte(flags)
	binary.Write(&b, binary.BigEndian, a.count)
	if withCred {
		b.Write(make([]byte, 16))
		binary.Write(&b, binary.BigEndian, uint16(len(a.credID)))
		b.Write(a.credID)
		b.Write(coseKey(&a.key.PublicKey))
	}
	return b.Bytes()
}

func (a *authenticator) register(challenge []byte, flags byte) Registration {
	ad := a.authData(flags|flagAT, true)
	var obj bytes.Buffer
	obj.Write([]byte{0xa3})
	obj.Write(append(head(3, 3), "fmt"...))
	obj.Write(append(head(3, 4), "none"...))
	obj.Write(append(head(3, 7), "attStmt"...))
	obj.Write([]byte{0xa0})
	obj.Write(append(head(3, 8), "authData"...))
	obj.Write([]byte{0x58, byte(len(ad))})
	obj.Write(ad)
	return Registration{ClientDataJSON: clientJSON("webauthn.create", challenge, "https://demobank.in"), AttestationObject: obj.Bytes()}
}

func (a *authenticator) assert(challenge []byte, flags byte, origin string) Assertion {
	a.count++
	ad := a.authData(flags, false)
	cd := clientJSON("webauthn.get", challenge, origin)
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.key, d[:])
	return Assertion{CredentialID: a.credID, ClientDataJSON: cd, AuthenticatorData: ad, Signature: sig}
}

func TestPasskeyFlow(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a := &authenticator{key: key, credID: []byte("credential-id-0001")}
	regChallenge := []byte("registration-challenge-012345678")
	cred, err := rp.VerifyRegistration(a.register(regChallenge, flagUP|flagUV|flagBE), regChallenge, true)
	if err != nil {
		t.Fatal(err)
	}
	if !cred.UV || !cred.BackupElig || cred.Alg != AlgES256 {
		t.Errorf("cred %+v", cred)
	}

	txChallenge := sha256.Sum256([]byte("PRAMAAN-TXN-1\n..."))
	res, err := rp.VerifyAssertion(a.assert(txChallenge[:], flagUP|flagUV, "https://demobank.in"), cred, txChallenge[:], true)
	if err != nil || !res.UserVerified || res.NewSignCount != 1 {
		t.Fatalf("assertion: %v %+v", err, res)
	}
	cred.SignCount = res.NewSignCount

	// Android app origin is accepted.
	if _, err := rp.VerifyAssertion(a.assert(txChallenge[:], flagUP|flagUV, "android:apk-key-hash:abc"), cred, txChallenge[:], true); err != nil {
		t.Errorf("android origin: %v", err)
	}
	cred.SignCount = a.count

	cases := map[string]func() error{
		"phishing origin": func() error {
			_, err := rp.VerifyAssertion(a.assert(txChallenge[:], flagUP|flagUV, "https://demobank-login.in"), cred, txChallenge[:], true)
			return err
		},
		"different transaction": func() error {
			other := sha256.Sum256([]byte("another txn"))
			_, err := rp.VerifyAssertion(a.assert(other[:], flagUP|flagUV, "https://demobank.in"), cred, txChallenge[:], true)
			return err
		},
		"no user verification": func() error {
			_, err := rp.VerifyAssertion(a.assert(txChallenge[:], flagUP, "https://demobank.in"), cred, txChallenge[:], true)
			return err
		},
		"tampered signature": func() error {
			as := a.assert(txChallenge[:], flagUP|flagUV, "https://demobank.in")
			as.Signature[len(as.Signature)-1] ^= 1
			_, err := rp.VerifyAssertion(as, cred, txChallenge[:], true)
			return err
		},
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Cloned authenticator: counter goes backwards.
	cred.SignCount = 100
	_, err = rp.VerifyAssertion(a.assert(txChallenge[:], flagUP|flagUV, "https://demobank.in"), cred, txChallenge[:], true)
	if !errors.Is(err, ErrCloned) {
		t.Errorf("clone: %v", err)
	}
}

func TestRegistrationRejections(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a := &authenticator{key: key, credID: []byte("cred")}
	ch := []byte("registration-challenge-012345678")
	if _, err := rp.VerifyRegistration(a.register(ch, flagUP), ch, true); err == nil {
		t.Error("registration without UV accepted when required")
	}
	if _, err := rp.VerifyRegistration(a.register(ch, flagUP|flagUV), []byte("other"), true); err == nil {
		t.Error("wrong challenge accepted")
	}
	other := RP{ID: "evil.in", Origins: rp.Origins}
	if _, err := other.VerifyRegistration(a.register(ch, flagUP|flagUV), ch, true); err == nil {
		t.Error("wrong rpId accepted")
	}
}
