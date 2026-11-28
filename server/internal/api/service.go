// Package api implements Pramaan's verification service and its HTTP API.
//
// Pramaan is designed to sit behind the integrator's backend (BFF): the
// app talks to the bank's backend, which already authenticates the user's
// session and relays Pramaan calls server-to-server with an API key. Pramaan
// therefore trusts the user ID in the path and never faces the internet.
package api

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/attest"
	"github.com/Breaktroughf1/pramaan/server/internal/audit"
	"github.com/Breaktroughf1/pramaan/server/internal/pin"
	"github.com/Breaktroughf1/pramaan/server/internal/policy"
	"github.com/Breaktroughf1/pramaan/server/internal/store"
	"github.com/Breaktroughf1/pramaan/server/internal/totp"
	"github.com/Breaktroughf1/pramaan/server/internal/txn"
	"github.com/Breaktroughf1/pramaan/server/internal/webauthn"
)

// Service holds dependencies and configuration.
type Service struct {
	Store            store.Store
	Audit            *audit.Log
	Attest           *attest.Verifier
	RP               webauthn.RP
	Policy           policy.Config
	PinPolicy        pin.Policy
	TOTPIssuer       string
	TxnTTL           time.Duration
	ChallengeTTL     time.Duration
	MaxAttempts      int
	ExternalTypes    []string // trusted backend-verified factors, e.g. "sms_otp"
	RequirePasskeyUV bool
	Now              func() time.Time
}

// Errors mapped to HTTP status codes.
var (
	ErrBadRequest = errors.New("bad request")
	ErrConflict   = errors.New("conflict")
	ErrForbidden  = errors.New("forbidden")
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadRequest, fmt.Sprintf(format, a...))
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func newID(prefix string) string {
	b := make([]byte, 15)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (s *Service) log(typ string, data map[string]any) {
	if s.Audit == nil {
		return
	}
	if _, err := s.Audit.Append(typ, data); err != nil {
		// Losing evidence is a compliance failure; surface it loudly.
		panic(fmt.Sprintf("audit log write failed: %v", err))
	}
}

func validUser(id string) error {
	if len(id) == 0 || len(id) > 64 || strings.ContainsAny(id, "/?#% \t\n") {
		return bad("invalid user id")
	}
	return nil
}

// --- device binding ----------------------------------------------------------

// NewChallenge issues a single-use challenge for "device" or "passkey".
func (s *Service) NewChallenge(userID, purpose string) (store.Challenge, error) {
	if err := validUser(userID); err != nil {
		return store.Challenge{}, err
	}
	c := store.Challenge{ID: newID("chl_"), UserID: userID, Purpose: purpose, Value: random(32),
		ExpiresAt: s.now().Add(s.ChallengeTTL)}
	return c, s.Store.PutChallenge(c)
}

func (s *Service) takeChallenge(id, userID, purpose string) (store.Challenge, error) {
	c, err := s.Store.TakeChallenge(id)
	if err != nil {
		return c, bad("unknown or already used challenge")
	}
	if c.UserID != userID || c.Purpose != purpose {
		return c, bad("challenge was issued for a different user or purpose")
	}
	if s.now().After(c.ExpiresAt) {
		return c, bad("challenge expired")
	}
	return c, nil
}

// RegisterDeviceRequest binds a device key.
type RegisterDeviceRequest struct {
	ChallengeID       string `json:"challengeId"`
	Label             string `json:"label"`
	Format            string `json:"format"`
	PublicKey         B64    `json:"publicKey"`
	CertChain         []B64  `json:"certChain,omitempty"`
	AttestationObject B64    `json:"attestationObject,omitempty"`
	KeyID             B64    `json:"keyId,omitempty"`
}

// RegisterDevice verifies attestation and stores the device.
func (s *Service) RegisterDevice(userID string, r RegisterDeviceRequest) (store.Device, error) {
	if err := validUser(userID); err != nil {
		return store.Device{}, err
	}
	if err := txn.CheckText(r.Label); err != nil {
		return store.Device{}, bad("label: %v", err)
	}
	c, err := s.takeChallenge(r.ChallengeID, userID, "device")
	if err != nil {
		return store.Device{}, err
	}
	chain := make([][]byte, len(r.CertChain))
	for i, c := range r.CertChain {
		chain[i] = c
	}
	res, err := s.Attest.Verify(attest.Request{Format: r.Format, Challenge: c.Value, SPKI: r.PublicKey,
		CertChain: chain, AttestationObject: r.AttestationObject, KeyID: r.KeyID})
	if err != nil {
		s.log("device.rejected", map[string]any{"user": userID, "format": r.Format, "reason": err.Error()})
		return store.Device{}, bad("%v", err)
	}
	d := store.Device{ID: newID("dev_"), UserID: userID, Label: r.Label, Format: res.Format,
		SecurityLevel: res.SecurityLevel, UserAuthBound: res.UserAuthBound, BiometricOnly: res.BiometricOnly,
		VerifiedBoot: res.VerifiedBoot, AppID: res.AppID, PublicKey: r.PublicKey, CreatedAt: s.now(), Status: "active"}
	if err := s.Store.PutDevice(d); err != nil {
		return store.Device{}, err
	}
	kh := sha256.Sum256(r.PublicKey)
	s.log("device.registered", map[string]any{"user": userID, "device": d.ID, "format": d.Format,
		"securityLevel": d.SecurityLevel, "userAuthBound": d.UserAuthBound, "verifiedBoot": d.VerifiedBoot,
		"keySha256": hex.EncodeToString(kh[:])})
	return d, nil
}

// RevokeDevice disables a device.
func (s *Service) RevokeDevice(userID, deviceID, reason string) error {
	err := s.Store.UpdateDevice(deviceID, func(d *store.Device) error {
		if d.UserID != userID {
			return store.ErrNotFound
		}
		d.Status = "revoked"
		return nil
	})
	if err == nil {
		s.log("device.revoked", map[string]any{"user": userID, "device": deviceID, "reason": reason})
	}
	return err
}

// --- knowledge and software-token factors -----------------------------------

// SetPIN sets or replaces a user's MPIN.
func (s *Service) SetPIN(userID, p string) error {
	if err := validUser(userID); err != nil {
		return err
	}
	h, err := pin.Hash(p)
	if err != nil {
		return bad("%v", err)
	}
	if err := s.Store.UpdateUser(userID, func(u *store.User) error {
		u.PIN = &pin.State{Hash: h}
		return nil
	}); err != nil {
		return err
	}
	s.log("pin.set", map[string]any{"user": userID})
	return nil
}

// BeginTOTP creates a pending TOTP credential and returns its otpauth URI.
func (s *Service) BeginTOTP(userID string) (string, error) {
	if err := validUser(userID); err != nil {
		return "", err
	}
	cfg := totp.Default
	secret, err := totp.NewSecret(cfg)
	if err != nil {
		return "", err
	}
	if err := s.Store.UpdateUser(userID, func(u *store.User) error {
		u.TOTP = &store.TOTPCred{Secret: secret, Config: cfg}
		return nil
	}); err != nil {
		return "", err
	}
	return totp.URI(s.TOTPIssuer, userID, secret, cfg), nil
}

// ConfirmTOTP activates the pending credential with a first valid code.
func (s *Service) ConfirmTOTP(userID, code string) error {
	err := s.Store.UpdateUser(userID, func(u *store.User) error {
		if u.TOTP == nil {
			return bad("no TOTP enrolment in progress")
		}
		step, err := totp.Verify(u.TOTP.Secret, code, s.now(), u.TOTP.LastStep, u.TOTP.Config)
		if err != nil {
			return bad("invalid code")
		}
		u.TOTP.LastStep, u.TOTP.Active = step, true
		return nil
	})
	if err == nil {
		s.log("totp.enrolled", map[string]any{"user": userID})
	}
	return err
}

// RegisterPasskey verifies and stores a passkey.
func (s *Service) RegisterPasskey(userID, challengeID string, reg webauthn.Registration) (*webauthn.Credential, error) {
	c, err := s.takeChallenge(challengeID, userID, "passkey")
	if err != nil {
		return nil, err
	}
	cred, err := s.RP.VerifyRegistration(reg, c.Value, s.RequirePasskeyUV)
	if err != nil {
		return nil, bad("%v", err)
	}
	err = s.Store.UpdateUser(userID, func(u *store.User) error {
		for _, p := range u.Passkeys {
			if string(p.ID) == string(cred.ID) {
				return bad("passkey already registered")
			}
		}
		u.Passkeys = append(u.Passkeys, *cred)
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log("passkey.registered", map[string]any{"user": userID, "backupEligible": cred.BackupElig, "uv": cred.UV})
	return cred, nil
}

// --- transactions ------------------------------------------------------------

// CreateTxnRequest starts a payment authentication.
type CreateTxnRequest struct {
	ID       string `json:"id,omitempty"` // optional; integrator's own reference
	UserID   string `json:"userId"`
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
	Payee    string `json:"payee"`
	PayeeID  string `json:"payeeId"`
	Purpose  string `json:"purpose"`
}

// CreateTxn issues a transaction challenge.
func (s *Service) CreateTxn(r CreateTxnRequest) (store.Txn, error) {
	if r.ID == "" {
		r.ID = newID("txn_")
	}
	if r.Currency == "" {
		r.Currency = "INR"
	}
	now := s.now()
	t := txn.Transaction{ID: r.ID, Nonce: B64(random(24)).String(), UserID: r.UserID, Amount: r.Amount,
		Currency: r.Currency, Payee: r.Payee, PayeeID: r.PayeeID, Purpose: r.Purpose,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(s.TxnTTL).Unix()}
	if err := t.Validate(); err != nil {
		return store.Txn{}, bad("%v", err)
	}
	rec := store.Txn{Txn: t, Status: "pending", UpdatedAt: now}
	if err := s.Store.PutTxn(rec); err != nil {
		return store.Txn{}, fmt.Errorf("%w: %w", ErrConflict, err)
	}
	ph := sha256.Sum256(t.Canonical())
	s.log("txn.created", map[string]any{"txn": t.ID, "user": t.UserID, "amount": t.Amount, "currency": t.Currency,
		"payloadSha256": hex.EncodeToString(ph[:])})
	return rec, nil
}

// PasskeyAssertion is a WebAuthn get() response.
type PasskeyAssertion struct {
	CredentialID      B64 `json:"credentialId"`
	ClientDataJSON    B64 `json:"clientDataJSON"`
	AuthenticatorData B64 `json:"authenticatorData"`
	Signature         B64 `json:"signature"`
}

// ExternalFactor is a factor verified by the integrator's backend.
type ExternalFactor struct {
	Type      string `json:"type"`
	Reference string `json:"reference"`
}

// VerifyTxnRequest carries the factors for one attempt.
type VerifyTxnRequest struct {
	DeviceID        string            `json:"deviceId,omitempty"`
	DeviceSignature B64               `json:"deviceSignature,omitempty"`
	PIN             string            `json:"pin,omitempty"`
	TOTP            string            `json:"totp,omitempty"`
	Passkey         *PasskeyAssertion `json:"passkey,omitempty"`
	External        []ExternalFactor  `json:"external,omitempty"`
}

const lease = 30 * time.Second

// VerifyTxn checks all presented factors and applies the policy.
func (s *Service) VerifyTxn(id string, r VerifyTxnRequest) (*policy.Decision, error) {
	now := s.now()
	var rec store.Txn
	// Claim the transaction so concurrent attempts cannot both succeed.
	err := s.Store.UpdateTxn(id, func(t *store.Txn) error {
		switch {
		case t.Status == "verifying" && now.Before(t.UpdatedAt.Add(lease)):
			return fmt.Errorf("%w: verification already in progress", ErrConflict)
		case t.Status == "verifying":
		case t.Status != "pending":
			return fmt.Errorf("%w: transaction is %s", ErrConflict, t.Status)
		}
		if now.Unix() > t.Txn.ExpiresAt {
			t.Status, t.UpdatedAt = "expired", now
			return &store.KeepError{Err: fmt.Errorf("%w: transaction expired", ErrConflict)}
		}
		t.Status, t.UpdatedAt = "verifying", now
		rec = *t
		return nil
	})
	if err != nil {
		return nil, err
	}
	t := rec.Txn
	payload := t.Canonical()
	var factors []policy.Factor
	var failures []string
	ctx := policy.Context{Amount: t.Amount, Now: now}

	if r.DeviceID != "" {
		f, dev, err := s.deviceFactor(t.UserID, r.DeviceID, payload, r.DeviceSignature)
		if err != nil {
			failures = append(failures, "device: "+err.Error())
		} else {
			factors = append(factors, f)
			ctx.DeviceBound, ctx.DeviceStatus = dev.CreatedAt, dev.Status
		}
	}
	if r.PIN != "" {
		if err := s.checkPIN(t.UserID, r.PIN); err != nil {
			failures = append(failures, err.Error())
		} else {
			factors = append(factors, policy.Factor{Type: "pin", Categories: []policy.Category{policy.Knowledge}})
		}
	}
	if r.TOTP != "" {
		if err := s.checkTOTP(t.UserID, r.TOTP); err != nil {
			failures = append(failures, err.Error())
		} else {
			factors = append(factors, policy.Factor{Type: "totp", Categories: []policy.Category{policy.Possession}, Dynamic: true})
		}
	}
	if r.Passkey != nil {
		f, err := s.passkeyFactor(t.UserID, payload, *r.Passkey)
		if err != nil {
			failures = append(failures, "passkey: "+err.Error())
		} else {
			factors = append(factors, f)
		}
	}
	for _, e := range r.External {
		if !slices.Contains(s.ExternalTypes, e.Type) {
			failures = append(failures, fmt.Sprintf("external factor %q is not enabled", e.Type))
			continue
		}
		factors = append(factors, policy.Factor{Type: e.Type, Categories: []policy.Category{policy.Possession},
			Dynamic: true, Detail: "verified by integrator, ref " + e.Reference})
	}

	d := policy.Evaluate(s.Policy, factors, ctx)
	if len(failures) > 0 {
		d.Approved = false
		d.Reasons = append(failures, d.Reasons...)
	}
	final := ""
	err = s.Store.UpdateTxn(id, func(rt *store.Txn) error {
		rt.Attempts++
		rt.Decision, rt.UpdatedAt = &d, s.now()
		switch {
		case d.Approved:
			rt.Status = "approved"
		case rt.Attempts >= s.MaxAttempts:
			rt.Status = "denied"
		default:
			rt.Status = "pending"
		}
		final = rt.Status
		return nil
	})
	if err != nil {
		return nil, err
	}
	types := make([]string, 0, len(d.Factors))
	for _, f := range d.Factors {
		types = append(types, f.Type)
	}
	cats := make([]string, 0, len(d.Categories))
	for _, c := range d.Categories {
		cats = append(cats, string(c))
	}
	s.log("txn.decision", map[string]any{"txn": t.ID, "user": t.UserID, "amount": t.Amount, "approved": d.Approved,
		"status": final, "policy": d.Policy, "factors": types, "categories": cats, "categoryCount": d.Count,
		"dynamic": d.Dynamic, "txnBound": d.TxnBound, "reasons": d.Reasons, "attempt": rec.Attempts + 1})
	return &d, nil
}

func (s *Service) deviceFactor(userID, deviceID string, payload, sig []byte) (policy.Factor, store.Device, error) {
	dev, err := s.Store.GetDevice(deviceID)
	if err != nil || dev.UserID != userID {
		return policy.Factor{}, dev, errors.New("unknown device")
	}
	if dev.Status != "active" {
		return policy.Factor{}, dev, errors.New("device is " + dev.Status)
	}
	pub, err := x509.ParsePKIXPublicKey(dev.PublicKey)
	if err != nil {
		return policy.Factor{}, dev, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return policy.Factor{}, dev, errors.New("device key is not ECDSA")
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(ec, digest[:], sig) {
		return policy.Factor{}, dev, errors.New("signature does not verify over the transaction")
	}
	_ = s.Store.UpdateDevice(dev.ID, func(d *store.Device) error { d.LastUsedAt = s.now(); return nil })
	f := policy.Factor{Type: "device_signature", Categories: []policy.Category{policy.Possession}, Dynamic: true,
		TxnBound: true, Detail: dev.SecurityLevel}
	switch {
	case dev.UserAuthBound && dev.BiometricOnly:
		f.Categories = append(f.Categories, policy.Inherence)
		f.Detail += ", attested biometric-bound key"
	case dev.UserAuthBound:
		f.Categories = append(f.Categories, policy.KnowledgeOrInherence)
		f.Detail += ", attested user-authentication-bound key"
	case s.Policy.TrustDeviceAssertedUV:
		f.Categories = append(f.Categories, policy.KnowledgeOrInherence)
		f.Detail += ", device-asserted user verification"
	}
	return f, dev, nil
}

func (s *Service) checkPIN(userID, p string) error {
	var lockedNow bool
	err := s.Store.UpdateUser(userID, func(u *store.User) error {
		if u.PIN == nil {
			return errors.New("pin: not set")
		}
		before := u.PIN.LockedUntil
		err := pin.Verify(u.PIN, p, s.now(), s.PinPolicy)
		if err != nil {
			lockedNow = errors.Is(err, pin.ErrLocked) && !u.PIN.LockedUntil.Equal(before)
			return &store.KeepError{Err: err}
		}
		return nil
	})
	if lockedNow {
		s.log("pin.lockout", map[string]any{"user": userID})
	}
	return err
}

func (s *Service) checkTOTP(userID, code string) error {
	return s.Store.UpdateUser(userID, func(u *store.User) error {
		if u.TOTP == nil || !u.TOTP.Active {
			return errors.New("totp: not enrolled")
		}
		step, err := totp.Verify(u.TOTP.Secret, code, s.now(), u.TOTP.LastStep, u.TOTP.Config)
		if err != nil {
			return errors.New("totp: invalid or reused code")
		}
		u.TOTP.LastStep = step
		return nil
	})
}

// PasskeyChallenge is the WebAuthn challenge for a transaction.
func PasskeyChallenge(t txn.Transaction) []byte {
	h := sha256.Sum256(t.Canonical())
	return h[:]
}

func (s *Service) passkeyFactor(userID string, payload []byte, a PasskeyAssertion) (policy.Factor, error) {
	challenge := sha256.Sum256(payload)
	var res *webauthn.AssertionResult
	err := s.Store.UpdateUser(userID, func(u *store.User) error {
		for i := range u.Passkeys {
			c := &u.Passkeys[i]
			if string(c.ID) != string(a.CredentialID) {
				continue
			}
			r, err := s.RP.VerifyAssertion(webauthn.Assertion{CredentialID: a.CredentialID, ClientDataJSON: a.ClientDataJSON,
				AuthenticatorData: a.AuthenticatorData, Signature: a.Signature}, c, challenge[:], s.RequirePasskeyUV)
			if err != nil {
				return err
			}
			c.SignCount, res = r.NewSignCount, r
			return nil
		}
		return errors.New("unknown credential")
	})
	if err != nil {
		return policy.Factor{}, err
	}
	f := policy.Factor{Type: "passkey", Categories: []policy.Category{policy.Possession}, Dynamic: true, TxnBound: true}
	if res.UserVerified && s.Policy.PasskeyUVCounts {
		f.Categories = append(f.Categories, policy.KnowledgeOrInherence)
	}
	return f, nil
}
