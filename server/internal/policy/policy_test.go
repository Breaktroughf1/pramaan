package policy

import (
	"strings"
	"testing"
	"time"
)

var (
	now     = time.Unix(1_800_000_000, 0)
	old     = now.Add(-30 * 24 * time.Hour)
	devSig  = Factor{Type: "device_signature", Categories: []Category{Possession}, Dynamic: true, TxnBound: true}
	devBio  = Factor{Type: "device_signature", Categories: []Category{Possession, Inherence}, Dynamic: true, TxnBound: true}
	devUV   = Factor{Type: "device_signature", Categories: []Category{Possession, KnowledgeOrInherence}, Dynamic: true, TxnBound: true}
	pinF    = Factor{Type: "pin", Categories: []Category{Knowledge}}
	totpF   = Factor{Type: "totp", Categories: []Category{Possession}, Dynamic: true}
	smsF    = Factor{Type: "sms_otp", Categories: []Category{Possession}, Dynamic: true}
	ctxOld  = Context{Amount: 100_00, DeviceBound: old, DeviceStatus: "active", Now: now}
	ctxNone = Context{Amount: 100_00, Now: now}
)

func TestRBIRules(t *testing.T) {
	cases := []struct {
		name    string
		factors []Factor
		ctx     Context
		ok      bool
		reason  string
	}{
		{"device signature + PIN", []Factor{devSig, pinF}, ctxOld, true, ""},
		{"attested biometric device key alone", []Factor{devBio}, ctxOld, true, ""},
		{"device key with PIN-or-biometric", []Factor{devUV}, ctxOld, true, ""},
		{"device signature + TOTP are both possession", []Factor{devSig, totpF}, ctxOld, false, "only 1"},
		{"SMS OTP + TOTP are both possession", []Factor{smsF, totpF}, ctxNone, false, "only 1"},
		{"PIN alone", []Factor{pinF}, ctxNone, false, "no dynamic"},
		{"SMS OTP + PIN: two categories but not txn-bound", []Factor{smsF, pinF}, ctxNone, false, "bound"},
		{"nothing", nil, ctxNone, false, "only 0"},
		{"revoked device", []Factor{devSig, pinF}, Context{Amount: 1, DeviceBound: old, DeviceStatus: "revoked", Now: now}, false, "revoked"},
		{"new device, small amount", []Factor{devSig, pinF}, Context{Amount: 1000_00, DeviceBound: now.Add(-time.Hour), DeviceStatus: "active", Now: now}, true, ""},
		{"new device, large amount", []Factor{devSig, pinF}, Context{Amount: 20000_00, DeviceBound: now.Add(-time.Hour), DeviceStatus: "active", Now: now}, false, "cooling"},
	}
	for _, c := range cases {
		d := Evaluate(Default, c.factors, c.ctx)
		if d.Approved != c.ok || (c.reason != "" && !strings.Contains(strings.Join(d.Reasons, ";"), c.reason)) {
			t.Errorf("%s: approved=%v reasons=%v", c.name, d.Approved, d.Reasons)
		}
	}
	strict := Default
	strict.MinFactors = 2
	if d := Evaluate(strict, []Factor{devBio}, ctxOld); d.Approved {
		t.Error("MinFactors=2 approved a single factor")
	}
	if d := Evaluate(strict, []Factor{devBio, pinF}, ctxOld); !d.Approved {
		t.Errorf("MinFactors=2 with two factors: %v", d.Reasons)
	}
	// Without the txn-binding requirement, SMS OTP + PIN satisfies the base rule.
	cfg := Default
	cfg.RequireTxnBinding = false
	if d := Evaluate(cfg, []Factor{smsF, pinF}, ctxNone); !d.Approved {
		t.Errorf("SMS+PIN under base rule: %v", d.Reasons)
	}
}

func TestCountCategories(t *testing.T) {
	cases := []struct {
		f    []Factor
		want int
	}{
		{[]Factor{{Categories: []Category{KnowledgeOrInherence}}}, 1},
		{[]Factor{{Categories: []Category{Knowledge, KnowledgeOrInherence}}}, 2},
		{[]Factor{{Categories: []Category{Knowledge, Inherence, KnowledgeOrInherence}}}, 2},
		{[]Factor{{Categories: []Category{Possession, Knowledge, Inherence}}}, 3},
	}
	for i, c := range cases {
		if n, _ := CountCategories(c.f); n != c.want {
			t.Errorf("case %d: %d want %d", i, n, c.want)
		}
	}
}
