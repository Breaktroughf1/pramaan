package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/BreaktroughF1/pramaan/server/internal/store"
	"github.com/BreaktroughF1/pramaan/server/internal/webauthn"
)

// B64 is binary data carried as unpadded base64url in JSON.
type B64 []byte

// String encodes b.
func (b B64) String() string { return base64.RawURLEncoding.EncodeToString(b) }

// MarshalJSON implements json.Marshaler.
func (b B64) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// UnmarshalJSON implements json.Unmarshaler.
func (b *B64) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("binary fields must be unpadded base64url")
	}
	*b = v
	return nil
}

// Handler serves the HTTP API.
type Handler struct {
	Svc     *Service
	keyHash [][32]byte
	mux     *http.ServeMux
	Log     *slog.Logger
}

// NewHandler builds the API. apiKeys must each be at least 32 characters.
func NewHandler(svc *Service, apiKeys []string, logger *slog.Logger) (*Handler, error) {
	if len(apiKeys) == 0 {
		return nil, errors.New("api: at least one API key is required")
	}
	h := &Handler{Svc: svc, mux: http.NewServeMux(), Log: logger}
	for _, k := range apiKeys {
		if len(k) < 32 {
			return nil, errors.New("api: API keys must be at least 32 characters")
		}
		h.keyHash = append(h.keyHash, sha256.Sum256([]byte(k)))
	}
	if h.Log == nil {
		h.Log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	m := h.mux
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	m.HandleFunc("POST /v1/users/{user}/devices/challenge", h.auth(h.deviceChallenge))
	m.HandleFunc("POST /v1/users/{user}/devices", h.auth(h.registerDevice))
	m.HandleFunc("GET /v1/users/{user}/devices", h.auth(h.listDevices))
	m.HandleFunc("DELETE /v1/users/{user}/devices/{device}", h.auth(h.revokeDevice))
	m.HandleFunc("PUT /v1/users/{user}/pin", h.auth(h.setPIN))
	m.HandleFunc("POST /v1/users/{user}/totp", h.auth(h.beginTOTP))
	m.HandleFunc("POST /v1/users/{user}/totp/confirm", h.auth(h.confirmTOTP))
	m.HandleFunc("POST /v1/users/{user}/passkeys/challenge", h.auth(h.passkeyChallenge))
	m.HandleFunc("POST /v1/users/{user}/passkeys", h.auth(h.registerPasskey))
	m.HandleFunc("POST /v1/transactions", h.auth(h.createTxn))
	m.HandleFunc("GET /v1/transactions/{id}", h.auth(h.getTxn))
	m.HandleFunc("POST /v1/transactions/{id}/verify", h.auth(h.verifyTxn))
	m.HandleFunc("GET /v1/audit/head", h.auth(h.auditHead))
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) auth(next func(http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(tok))
		valid := 0
		for _, k := range h.keyHash {
			valid |= subtle.ConstantTimeCompare(sum[:], k[:])
		}
		if !ok || valid != 1 {
			writeErr(w, http.StatusUnauthorized, "missing or invalid API key")
			return
		}
		start := time.Now()
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		v, err := next(w, r)
		status := http.StatusOK
		if err != nil {
			status = statusFor(err)
			msg := err.Error()
			if status == http.StatusInternalServerError {
				msg = "internal error"
				h.Log.Error("request failed", "path", r.URL.Path, "err", err)
			}
			writeErr(w, status, msg)
		} else {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost && strings.HasSuffix(r.Pattern, "devices") {
				status = http.StatusCreated
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		h.Log.Info("request", "method", r.Method, "route", r.Pattern, "status", status, "ms", time.Since(start).Milliseconds())
	}
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, ErrBadRequest):
		return http.StatusBadRequest
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusInternalServerError
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return bad("invalid JSON body: %v", err)
	}
	if dec.More() {
		return bad("unexpected data after JSON body")
	}
	return nil
}

type challengeResp struct {
	ChallengeID string    `json:"challengeId"`
	Challenge   B64       `json:"challenge"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

func (h *Handler) deviceChallenge(_ http.ResponseWriter, r *http.Request) (any, error) {
	c, err := h.Svc.NewChallenge(r.PathValue("user"), "device")
	return challengeResp{c.ID, c.Value, c.ExpiresAt}, err
}

type deviceResp struct {
	ID            string    `json:"id"`
	Label         string    `json:"label"`
	Format        string    `json:"format"`
	SecurityLevel string    `json:"securityLevel"`
	UserAuthBound bool      `json:"userAuthBound"`
	VerifiedBoot  bool      `json:"verifiedBoot"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"createdAt"`
	CoolingUntil  time.Time `json:"coolingUntil"`
}

func (h *Handler) toDevice(d store.Device) deviceResp {
	return deviceResp{d.ID, d.Label, d.Format, d.SecurityLevel, d.UserAuthBound, d.VerifiedBoot, d.Status, d.CreatedAt,
		d.CreatedAt.Add(h.Svc.Policy.NewDeviceCooling)}
}

func (h *Handler) registerDevice(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req RegisterDeviceRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	d, err := h.Svc.RegisterDevice(r.PathValue("user"), req)
	if err != nil {
		return nil, err
	}
	return h.toDevice(d), nil
}

func (h *Handler) listDevices(_ http.ResponseWriter, r *http.Request) (any, error) {
	ds, err := h.Svc.Store.ListDevices(r.PathValue("user"))
	out := make([]deviceResp, 0, len(ds))
	for _, d := range ds {
		out = append(out, h.toDevice(d))
	}
	return map[string]any{"devices": out}, err
}

func (h *Handler) revokeDevice(_ http.ResponseWriter, r *http.Request) (any, error) {
	err := h.Svc.RevokeDevice(r.PathValue("user"), r.PathValue("device"), r.URL.Query().Get("reason"))
	return map[string]string{"status": "revoked"}, err
}

func (h *Handler) setPIN(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		PIN string `json:"pin"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return map[string]string{"status": "set"}, h.Svc.SetPIN(r.PathValue("user"), req.PIN)
}

func (h *Handler) beginTOTP(_ http.ResponseWriter, r *http.Request) (any, error) {
	uri, err := h.Svc.BeginTOTP(r.PathValue("user"))
	return map[string]string{"otpauthUri": uri}, err
}

func (h *Handler) confirmTOTP(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	return map[string]string{"status": "active"}, h.Svc.ConfirmTOTP(r.PathValue("user"), req.Code)
}

func (h *Handler) passkeyChallenge(_ http.ResponseWriter, r *http.Request) (any, error) {
	c, err := h.Svc.NewChallenge(r.PathValue("user"), "passkey")
	if err != nil {
		return nil, err
	}
	return map[string]any{"challengeId": c.ID, "challenge": B64(c.Value), "expiresAt": c.ExpiresAt,
		"rpId": h.Svc.RP.ID, "userVerification": map[bool]string{true: "required", false: "preferred"}[h.Svc.RequirePasskeyUV]}, nil
}

func (h *Handler) registerPasskey(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req struct {
		ChallengeID       string `json:"challengeId"`
		ClientDataJSON    B64    `json:"clientDataJSON"`
		AttestationObject B64    `json:"attestationObject"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c, err := h.Svc.RegisterPasskey(r.PathValue("user"), req.ChallengeID,
		webauthn.Registration{ClientDataJSON: req.ClientDataJSON, AttestationObject: req.AttestationObject})
	if err != nil {
		return nil, err
	}
	return map[string]any{"credentialId": B64(c.ID), "backupEligible": c.BackupElig}, nil
}

type txnResp struct {
	ID               string    `json:"id"`
	Status           string    `json:"status"`
	Payload          string    `json:"payload"` // canonical text the device signs
	PasskeyChallenge B64       `json:"passkeyChallenge"`
	ExpiresAt        time.Time `json:"expiresAt"`
	Attempts         int       `json:"attempts"`
	Decision         any       `json:"decision,omitempty"`
}

func toTxn(t store.Txn) txnResp {
	resp := txnResp{ID: t.Txn.ID, Status: t.Status, Payload: string(t.Txn.Canonical()),
		PasskeyChallenge: PasskeyChallenge(t.Txn), ExpiresAt: time.Unix(t.Txn.ExpiresAt, 0).UTC(), Attempts: t.Attempts}
	if t.Decision != nil {
		resp.Decision = t.Decision
	}
	return resp
}

func (h *Handler) createTxn(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req CreateTxnRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	t, err := h.Svc.CreateTxn(req)
	if err != nil {
		return nil, err
	}
	return toTxn(t), nil
}

func (h *Handler) getTxn(_ http.ResponseWriter, r *http.Request) (any, error) {
	t, err := h.Svc.Store.GetTxn(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	return toTxn(t), nil
}

func (h *Handler) verifyTxn(_ http.ResponseWriter, r *http.Request) (any, error) {
	var req VerifyTxnRequest
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	d, err := h.Svc.VerifyTxn(r.PathValue("id"), req)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func (h *Handler) auditHead(_ http.ResponseWriter, _ *http.Request) (any, error) {
	if h.Svc.Audit == nil {
		return nil, fmt.Errorf("%w: audit log disabled", ErrConflict)
	}
	hash, seq := h.Svc.Audit.Head()
	return map[string]any{"hash": hash, "seq": seq}, nil
}
