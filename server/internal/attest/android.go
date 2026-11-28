package attest

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// OIDKeyDescription is the Android Key Attestation extension.
var OIDKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}

type keyDescription struct {
	AttestationVersion       int
	AttestationSecurityLevel asn1.Enumerated
	KeymasterVersion         int
	KeymasterSecurityLevel   asn1.Enumerated
	AttestationChallenge     []byte
	UniqueID                 []byte
	SoftwareEnforced         asn1.RawValue
	TeeEnforced              asn1.RawValue
}

// AuthorizationList tags (KeyMint).
const (
	tagPurpose     = 1
	tagAlgorithm   = 2
	tagECCurve     = 10
	tagNoAuth      = 503
	tagUserAuth    = 504
	tagAuthTimeout = 505
	tagRootOfTrust = 704
	tagAppID       = 709
)

// Android security levels and enums.
const (
	secSoftware   = 0
	secTEE        = 1
	secStrongBox  = 2
	algEC         = 3
	curveP256     = 1
	purposeSign   = 2
	authPassword  = 1
	authBiometric = 2
	bootVerified  = 0
)

type authList struct {
	purposes     []int
	algorithm    int
	curve        int
	noAuth       bool
	userAuthType int
	hasUserAuth  bool
	authTimeout  int64 // seconds; > 0 means one unlock authorises use for that long
	rootOfTrust  *rootOfTrust
	appID        []byte
}

type rootOfTrust struct {
	VerifiedBootKey   []byte
	DeviceLocked      bool
	VerifiedBootState asn1.Enumerated
	VerifiedBootHash  []byte `asn1:"optional"`
}

func parseAuthList(raw asn1.RawValue) (*authList, error) {
	if raw.Tag != asn1.TagSequence {
		return nil, errors.New("authorization list is not a SEQUENCE")
	}
	al := &authList{algorithm: -1, curve: -1}
	rest := raw.Bytes
	for len(rest) > 0 {
		var el asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &el)
		if err != nil {
			return nil, err
		}
		if el.Class != asn1.ClassContextSpecific {
			continue
		}
		inner := el.Bytes // explicit tagging: inner TLV
		switch el.Tag {
		case tagPurpose:
			var set []int
			if _, err := asn1.UnmarshalWithParams(inner, &set, "set"); err != nil {
				return nil, fmt.Errorf("purpose: %w", err)
			}
			al.purposes = set
		case tagAlgorithm:
			if _, err := asn1.Unmarshal(inner, &al.algorithm); err != nil {
				return nil, fmt.Errorf("algorithm: %w", err)
			}
		case tagECCurve:
			if _, err := asn1.Unmarshal(inner, &al.curve); err != nil {
				return nil, fmt.Errorf("ecCurve: %w", err)
			}
		case tagNoAuth:
			al.noAuth = true
		case tagUserAuth:
			if _, err := asn1.Unmarshal(inner, &al.userAuthType); err != nil {
				return nil, fmt.Errorf("userAuthType: %w", err)
			}
			al.hasUserAuth = true
		case tagAuthTimeout:
			if _, err := asn1.Unmarshal(inner, &al.authTimeout); err != nil {
				return nil, fmt.Errorf("authTimeout: %w", err)
			}
		case tagRootOfTrust:
			var r rootOfTrust
			if _, err := asn1.Unmarshal(inner, &r); err != nil {
				return nil, fmt.Errorf("rootOfTrust: %w", err)
			}
			al.rootOfTrust = &r
		case tagAppID:
			if _, err := asn1.Unmarshal(inner, &al.appID); err != nil {
				return nil, fmt.Errorf("attestationApplicationId: %w", err)
			}
		}
	}
	return al, nil
}

type packageInfo struct {
	PackageName []byte
	Version     int64
}

type applicationID struct {
	PackageInfos     []packageInfo `asn1:"set"`
	SignatureDigests [][]byte      `asn1:"set"`
}

func (v *Verifier) android(r Request) (*Result, error) {
	certs, err := verifyChain(r.CertChain, v.AndroidRoots, v.now())
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		if v.AndroidRevoked[serialKey(c)] {
			return nil, fmt.Errorf("attest: certificate serial %s is revoked by Google", serialKey(c))
		}
	}
	leaf := certs[0]
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, r.SPKI) {
		return nil, errors.New("attest: attested key is not the submitted signing key")
	}
	var ext []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(OIDKeyDescription) {
			ext = e.Value
		}
	}
	if ext == nil {
		return nil, errors.New("attest: leaf has no key attestation extension")
	}
	var kd keyDescription
	if rest, err := asn1.Unmarshal(ext, &kd); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("attest: malformed KeyDescription: %w", err)
	}
	if subtle.ConstantTimeCompare(kd.AttestationChallenge, r.Challenge) != 1 {
		return nil, ErrChallenge
	}
	res := &Result{Format: "android-key"}
	switch int(kd.AttestationSecurityLevel) {
	case secStrongBox:
		res.SecurityLevel = LevelStrongBox
	case secTEE:
		res.SecurityLevel = LevelTEE
	default:
		return nil, errors.New("attest: key is software-backed, not in secure hardware")
	}
	if km := int(kd.KeymasterSecurityLevel); km != secTEE && km != secStrongBox {
		return nil, errors.New("attest: KeyMint reports a software security level")
	}
	if v.RequireStrongBox && res.SecurityLevel != LevelStrongBox {
		return nil, errors.New("attest: StrongBox is required by policy")
	}
	hw, err := parseAuthList(kd.TeeEnforced)
	if err != nil {
		return nil, fmt.Errorf("attest: hardware authorization list: %w", err)
	}
	sw, err := parseAuthList(kd.SoftwareEnforced)
	if err != nil {
		return nil, fmt.Errorf("attest: software authorization list: %w", err)
	}
	if hw.algorithm != algEC || hw.curve != curveP256 || !slices.Contains(hw.purposes, purposeSign) {
		return nil, errors.New("attest: hardware does not enforce an EC P-256 signing key")
	}
	// User authentication counts only when it is required for every use: a
	// key with an auth timeout can sign without a fresh biometric or PIN.
	if hw.hasUserAuth && !hw.noAuth && hw.authTimeout == 0 && hw.userAuthType&(authPassword|authBiometric) != 0 {
		res.UserAuthBound = true
		res.BiometricOnly = hw.userAuthType == authBiometric
	}
	if rot := hw.rootOfTrust; rot != nil && int(rot.VerifiedBootState) == bootVerified && rot.DeviceLocked {
		res.VerifiedBoot = true
	}
	if v.RequireVerifiedBoot && !res.VerifiedBoot {
		return nil, errors.New("attest: device bootloader is unlocked or boot is not verified")
	}
	appRaw := hw.appID
	if appRaw == nil {
		appRaw = sw.appID
	}
	if appRaw == nil {
		return nil, errors.New("attest: no attestationApplicationId")
	}
	var app applicationID
	if _, err := asn1.Unmarshal(appRaw, &app); err != nil {
		return nil, fmt.Errorf("attest: attestationApplicationId: %w", err)
	}
	var names []string
	for _, p := range app.PackageInfos {
		names = append(names, string(p.PackageName))
	}
	matched := ""
	for _, n := range names {
		if slices.Contains(v.AndroidPackages, n) {
			matched = n
		}
	}
	if matched == "" {
		return nil, fmt.Errorf("attest: package %v is not allowed", names)
	}
	if len(v.AndroidSigners) > 0 {
		ok := false
		for _, d := range app.SignatureDigests {
			for _, want := range v.AndroidSigners {
				if strings.EqualFold(hex.EncodeToString(d), strings.ReplaceAll(want, ":", "")) {
					ok = true
				}
			}
		}
		if !ok {
			return nil, errors.New("attest: app is not signed with an allowed certificate (repackaged app?)")
		}
	}
	res.AppID = matched
	return res, nil
}

// SignerDigest returns the hex SHA-256 of a signing certificate, as listed in
// AndroidSigners.
func SignerDigest(certDER []byte) string {
	s := sha256.Sum256(certDER)
	return hex.EncodeToString(s[:])
}
