// Package config loads Pramaan's configuration and wires the service.
package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/api"
	"github.com/Breaktroughf1/pramaan/server/internal/attest"
	"github.com/Breaktroughf1/pramaan/server/internal/audit"
	"github.com/Breaktroughf1/pramaan/server/internal/pin"
	"github.com/Breaktroughf1/pramaan/server/internal/policy"
	"github.com/Breaktroughf1/pramaan/server/internal/store"
	"github.com/Breaktroughf1/pramaan/server/internal/webauthn"
)

// Config is the JSON configuration file. Secrets come from the environment:
// PRAMAAN_API_KEYS (comma-separated), PRAMAAN_AUDIT_KEY and PRAMAAN_STORE_KEY
// (64 hex characters each).
type Config struct {
	Organisation        string `json:"organisation"`
	Listen              string `json:"listen"`
	TLSCert             string `json:"tlsCert,omitempty"`
	TLSKey              string `json:"tlsKey,omitempty"`
	DataDir             string `json:"dataDir"`
	TxnTTLSeconds       int    `json:"txnTtlSeconds"`
	ChallengeTTLSeconds int    `json:"challengeTtlSeconds"`
	MaxAttempts         int    `json:"maxAttempts"`
	Android             struct {
		RootsFile           string   `json:"rootsFile"`
		Packages            []string `json:"packages"`
		Signers             []string `json:"signers"`
		RevocationsFile     string   `json:"revocationsFile"`
		RequireStrongBox    bool     `json:"requireStrongBox"`
		RequireVerifiedBoot bool     `json:"requireVerifiedBoot"`
	} `json:"android"`
	Apple struct {
		RootsFile        string   `json:"rootsFile"`
		AppIDs           []string `json:"appIds"`
		AllowDevelopment bool     `json:"allowDevelopment"`
	} `json:"apple"`
	AllowUnattested bool `json:"allowUnattested"`
	WebAuthn        struct {
		RPID      string   `json:"rpId"`
		Origins   []string `json:"origins"`
		RequireUV bool     `json:"requireUserVerification"`
	} `json:"webauthn"`
	TOTPIssuer      string   `json:"totpIssuer"`
	ExternalFactors []string `json:"externalFactors"`
	Policy          struct {
		MinCategories         int    `json:"minCategories"`
		MinFactors            int    `json:"minFactors"`
		RequireDynamic        *bool  `json:"requireDynamic"`
		RequireTxnBinding     *bool  `json:"requireTxnBinding"`
		NewDeviceCoolingHours *int   `json:"newDeviceCoolingHours"`
		NewDeviceLimit        *int64 `json:"newDeviceLimitMinorUnits"`
		TrustDeviceAssertedUV bool   `json:"trustDeviceAssertedUserVerification"`
		PasskeyUVCounts       bool   `json:"passkeyUserVerificationCounts"`
	} `json:"policy"`
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	if c.TxnTTLSeconds == 0 {
		c.TxnTTLSeconds = 300
	}
	if c.ChallengeTTLSeconds == 0 {
		c.ChallengeTTLSeconds = 300
	}
	if c.MaxAttempts == 0 {
		c.MaxAttempts = 3
	}
	if c.TOTPIssuer == "" {
		c.TOTPIssuer = c.Organisation
	}
	if c.Android.RootsFile == "" && c.Apple.RootsFile == "" && !c.AllowUnattested {
		return nil, errors.New("config: configure android.rootsFile and/or apple.rootsFile (or allowUnattested for development)")
	}
	if c.Android.RootsFile != "" && len(c.Android.Packages) == 0 {
		return nil, errors.New("config: android.packages must list your app's package name")
	}
	if c.Android.RootsFile != "" && len(c.Android.Signers) == 0 {
		return nil, errors.New("config: android.signers must list the SHA-256 of your release signing certificate; without it a repackaged app is accepted")
	}
	if c.Android.RootsFile != "" && c.Android.RevocationsFile == "" {
		return nil, errors.New("config: android.revocationsFile is required: save https://android.googleapis.com/attestation/status and refresh it daily, or revoked device keys are accepted")
	}
	if c.Apple.RootsFile != "" && len(c.Apple.AppIDs) == 0 {
		return nil, errors.New("config: apple.appIds must list TEAMID.bundle.id")
	}
	return &c, nil
}

// PolicyConfig derives the policy with defaults.
func (c *Config) PolicyConfig() policy.Config {
	p := policy.Default
	if c.Policy.MinCategories > 0 {
		p.MinCategories = c.Policy.MinCategories
	}
	if c.Policy.MinFactors > 0 {
		p.MinFactors = c.Policy.MinFactors
	}
	if c.Policy.RequireDynamic != nil {
		p.RequireDynamic = *c.Policy.RequireDynamic
	}
	if c.Policy.RequireTxnBinding != nil {
		p.RequireTxnBinding = *c.Policy.RequireTxnBinding
	}
	if c.Policy.NewDeviceCoolingHours != nil {
		p.NewDeviceCooling = time.Duration(*c.Policy.NewDeviceCoolingHours) * time.Hour
	}
	if c.Policy.NewDeviceLimit != nil {
		p.NewDeviceLimit = *c.Policy.NewDeviceLimit
	}
	p.TrustDeviceAssertedUV = c.Policy.TrustDeviceAssertedUV
	p.PasskeyUVCounts = c.Policy.PasskeyUVCounts
	return p
}

// Factors lists the enabled factor types for the evidence pack.
func (c *Config) Factors() []string {
	f := []string{"device_signature", "pin", "totp"}
	if c.WebAuthn.RPID != "" {
		f = append(f, "passkey")
	}
	return append(f, c.ExternalFactors...)
}

// AttestationSummary describes attestation settings.
func (c *Config) AttestationSummary() map[string]any {
	return map[string]any{"android": c.Android.RootsFile != "", "apple": c.Apple.RootsFile != "",
		"requireStrongBox": c.Android.RequireStrongBox, "requireVerifiedBoot": c.Android.RequireVerifiedBoot,
		"allowUnattested": c.AllowUnattested}
}

// HexKey decodes a 32-byte hex key from an environment variable.
func HexKey(name string, getenv func(string) string) ([]byte, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return nil, fmt.Errorf("%s is not set (generate one with: pramaan gen-key)", name)
	}
	k, err := hex.DecodeString(v)
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("%s must be 64 hex characters", name)
	}
	return k, nil
}

// Server is a wired service.
type Server struct {
	Service *api.Service
	Handler *api.Handler
	Close   func() error
}

// Build wires the service from configuration and environment.
func Build(c *Config, getenv func(string) string, logger *slog.Logger) (*Server, error) {
	auditKey, err := HexKey("PRAMAAN_AUDIT_KEY", getenv)
	if err != nil {
		return nil, err
	}
	storeKey, err := HexKey("PRAMAAN_STORE_KEY", getenv)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, k := range strings.Split(getenv("PRAMAAN_API_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return nil, err
	}
	st, err := store.NewMemory(filepath.Join(c.DataDir, "state.enc"), storeKey)
	if err != nil {
		return nil, err
	}
	log, err := audit.Open(filepath.Join(c.DataDir, "audit.jsonl"), auditKey, nil)
	if err != nil {
		return nil, err
	}
	v := &attest.Verifier{AndroidPackages: c.Android.Packages, AndroidSigners: c.Android.Signers,
		RequireStrongBox: c.Android.RequireStrongBox, RequireVerifiedBoot: c.Android.RequireVerifiedBoot,
		AppleAppIDs: c.Apple.AppIDs, AllowAppleDevelopment: c.Apple.AllowDevelopment, AllowNone: c.AllowUnattested}
	if c.Android.RootsFile != "" {
		if v.AndroidRoots, err = attest.LoadPool(c.Android.RootsFile); err != nil {
			return nil, err
		}
	}
	if c.Android.RevocationsFile != "" {
		if v.AndroidRevoked, err = attest.LoadAndroidRevocations(c.Android.RevocationsFile); err != nil {
			return nil, err
		}
	}
	if c.Apple.RootsFile != "" {
		if v.AppleRoots, err = attest.LoadPool(c.Apple.RootsFile); err != nil {
			return nil, err
		}
	}
	svc := &api.Service{Store: st, Audit: log, Attest: v,
		RP:     webauthn.RP{ID: c.WebAuthn.RPID, Origins: c.WebAuthn.Origins},
		Policy: c.PolicyConfig(), PinPolicy: pin.DefaultPolicy, TOTPIssuer: c.TOTPIssuer,
		TxnTTL: time.Duration(c.TxnTTLSeconds) * time.Second, ChallengeTTL: time.Duration(c.ChallengeTTLSeconds) * time.Second,
		MaxAttempts: c.MaxAttempts, ExternalTypes: c.ExternalFactors, RequirePasskeyUV: c.WebAuthn.RequireUV}
	h, err := api.NewHandler(svc, keys, logger)
	if err != nil {
		_ = log.Close()
		return nil, err
	}
	return &Server{Service: svc, Handler: h, Close: log.Close}, nil
}
