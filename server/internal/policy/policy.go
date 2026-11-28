// Package policy decides whether a set of verified factors authenticates a
// digital payment under a two-factor rule set modelled on the RBI
// Authentication Mechanisms for Digital Payment Transactions Directions, 2025:
// at least two factors from distinct categories, at least one of them
// dynamic. Pramaan additionally requires (by default) that at least one
// factor is cryptographically bound to the transaction details.
//
// This package encodes an engineering interpretation, not legal advice.
// Compliance teams must confirm the mapping against the official text.
package policy

import (
	"fmt"
	"sort"
	"time"
)

// Category is an authentication factor category.
type Category string

// Categories. KnowledgeOrInherence is on-device user verification where the
// verifier cannot tell whether a biometric or the device PIN was used; it
// counts as one category distinct from possession.
const (
	Possession           Category = "possession"
	Knowledge            Category = "knowledge"
	Inherence            Category = "inherence"
	KnowledgeOrInherence Category = "knowledge-or-inherence"
)

// Factor is one verified factor.
type Factor struct {
	Type       string     `json:"type"` // device_signature, passkey, totp, pin, sms_otp...
	Categories []Category `json:"categories"`
	Dynamic    bool       `json:"dynamic"`  // unique to this authentication
	TxnBound   bool       `json:"txnBound"` // cryptographically covers amount and payee
	Detail     string     `json:"detail,omitempty"`
}

// Config holds the rule set.
type Config struct {
	Name          string `json:"name"`
	MinCategories int    `json:"minCategories"`
	// MinFactors requires this many separately presented factors. With 1, an
	// attested biometric-bound device key alone can cover two categories.
	MinFactors        int           `json:"minFactors"`
	RequireDynamic    bool          `json:"requireDynamic"`
	RequireTxnBinding bool          `json:"requireTxnBinding"`
	NewDeviceCooling  time.Duration `json:"newDeviceCooling"`
	NewDeviceLimit    int64         `json:"newDeviceLimit"` // max amount (minor units) during cooling; 0 = block all
	// TrustDeviceAssertedUV counts on-device user verification that hardware
	// did not attest (iOS Secure Enclave access control, unattested Android).
	TrustDeviceAssertedUV bool `json:"trustDeviceAssertedUV"`
	// PasskeyUVCounts counts a passkey's user-verification flag as a second
	// category. FIDO treats UV passkeys as multi-factor; confirm with your
	// compliance team before enabling.
	PasskeyUVCounts bool `json:"passkeyUVCounts"`
}

// Default is the conservative rule set.
var Default = Config{Name: "rbi-2fa-v1", MinCategories: 2, MinFactors: 1, RequireDynamic: true, RequireTxnBinding: true,
	NewDeviceCooling: 24 * time.Hour, NewDeviceLimit: 5_000_00}

// Context is transaction context for risk rules.
type Context struct {
	Amount       int64
	DeviceBound  time.Time // when the signing device was registered; zero if no device factor
	DeviceStatus string
	Now          time.Time
}

// Decision is the outcome.
type Decision struct {
	Approved   bool       `json:"approved"`
	Policy     string     `json:"policy"`
	Categories []Category `json:"categories"`
	Count      int        `json:"categoryCount"`
	Dynamic    bool       `json:"dynamic"`
	TxnBound   bool       `json:"txnBound"`
	Factors    []Factor   `json:"factors"`
	Reasons    []string   `json:"reasons,omitempty"`
}

// CountCategories returns the number of distinct categories covered.
func CountCategories(fs []Factor) (int, []Category) {
	set := map[Category]bool{}
	for _, f := range fs {
		for _, c := range f.Categories {
			set[c] = true
		}
	}
	n := 0
	for _, c := range []Category{Possession, Knowledge, Inherence} {
		if set[c] {
			n++
		}
	}
	if set[KnowledgeOrInherence] && (!set[Knowledge] || !set[Inherence]) {
		n++
	}
	out := make([]Category, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return n, out
}

// Evaluate applies the rule set.
func Evaluate(cfg Config, fs []Factor, ctx Context) Decision {
	d := Decision{Policy: cfg.Name, Factors: fs}
	if d.Factors == nil {
		d.Factors = []Factor{}
	}
	d.Count, d.Categories = CountCategories(fs)
	for _, f := range fs {
		d.Dynamic = d.Dynamic || f.Dynamic
		d.TxnBound = d.TxnBound || f.TxnBound
	}
	if d.Count < cfg.MinCategories {
		d.Reasons = append(d.Reasons, fmt.Sprintf("only %d distinct factor categories (need %d)", d.Count, cfg.MinCategories))
	}
	if len(fs) < cfg.MinFactors {
		d.Reasons = append(d.Reasons, fmt.Sprintf("only %d separately presented factors (need %d)", len(fs), cfg.MinFactors))
	}
	if cfg.RequireDynamic && !d.Dynamic {
		d.Reasons = append(d.Reasons, "no dynamic factor")
	}
	if cfg.RequireTxnBinding && !d.TxnBound {
		d.Reasons = append(d.Reasons, "no factor is bound to the transaction details")
	}
	if ctx.DeviceStatus != "" && ctx.DeviceStatus != "active" {
		d.Reasons = append(d.Reasons, "device is "+ctx.DeviceStatus)
	}
	if !ctx.DeviceBound.IsZero() && cfg.NewDeviceCooling > 0 && ctx.Now.Sub(ctx.DeviceBound) < cfg.NewDeviceCooling &&
		ctx.Amount > cfg.NewDeviceLimit {
		d.Reasons = append(d.Reasons, fmt.Sprintf("device bound %s ago is in its cooling period; amount exceeds the new-device limit",
			ctx.Now.Sub(ctx.DeviceBound).Round(time.Minute)))
	}
	d.Approved = len(d.Reasons) == 0
	return d
}
