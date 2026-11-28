package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/attest"
	"github.com/Breaktroughf1/pramaan/server/internal/attest/attesttest"
	"github.com/Breaktroughf1/pramaan/server/internal/audit"
	"github.com/Breaktroughf1/pramaan/server/internal/evidence"
	"github.com/Breaktroughf1/pramaan/server/internal/totp"
)

const apiKey = "test-api-key-0123456789abcdef0123456789"

var b64 = base64.RawURLEncoding

type client struct {
	t   *testing.T
	url string
}

func (c client) do(method, path string, body any, out any) int {
	c.t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, c.url+path, r)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

type env struct {
	c       client
	android *attesttest.Android
	dir     string
	srv     *Server
	cfg     *Config
	auditK  string
}

func setup(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	android := attesttest.NewAndroid()
	roots := filepath.Join(dir, "roots.pem")
	os.WriteFile(roots, android.RootPEM, 0o600)
	signer := attest.SignerDigest([]byte("release-cert"))
	revocations := filepath.Join(dir, "status.json")
	os.WriteFile(revocations, []byte(`{"entries":{}}`), 0o600)
	cfgJSON := fmt.Sprintf(`{"organisation":"Demo Bank","dataDir":%q,"android":{"rootsFile":%q,"packages":["in.demobank.app"],"signers":[%q],"revocationsFile":%q},
		"externalFactors":["sms_otp"],"policy":{"newDeviceCoolingHours":0}}`, filepath.Join(dir, "data"), roots, signer, revocations)
	cfgPath := filepath.Join(dir, "pramaan.json")
	os.WriteFile(cfgPath, []byte(cfgJSON), 0o600)
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"PRAMAAN_AUDIT_KEY": strings.Repeat("ab", 32), "PRAMAAN_STORE_KEY": strings.Repeat("cd", 32), "PRAMAAN_API_KEYS": apiKey}
	srv, err := Build(cfg, func(k string) string { return keys[k] }, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler)
	t.Cleanup(func() { ts.Close(); srv.Close() })
	return &env{c: client{t, ts.URL}, android: android, dir: dir, srv: srv, cfg: cfg, auditK: keys["PRAMAAN_AUDIT_KEY"]}
}

func (e *env) enrol(user string) (*attesttest.Device, string) {
	e.c.t.Helper()
	var ch struct {
		ChallengeID string `json:"challengeId"`
		Challenge   string `json:"challenge"`
	}
	if s := e.c.do("POST", "/v1/users/"+user+"/devices/challenge", nil, &ch); s != 200 {
		e.c.t.Fatalf("challenge: %d", s)
	}
	raw, _ := b64.DecodeString(ch.Challenge)
	sig := sha256.Sum256([]byte("release-cert"))
	dev := e.android.Attest(raw, "in.demobank.app", sig[:])
	chain := []string{}
	for _, c := range dev.Chain {
		chain = append(chain, b64.EncodeToString(c))
	}
	var d map[string]any
	s := e.c.do("POST", "/v1/users/"+user+"/devices", map[string]any{"challengeId": ch.ChallengeID, "label": "Pixel 9",
		"format": "android-key", "publicKey": b64.EncodeToString(dev.SPKI), "certChain": chain}, &d)
	if s != 201 || d["securityLevel"] != "tee" || d["userAuthBound"] != true {
		e.c.t.Fatalf("register device: %d %v", s, d)
	}
	return dev, d["id"].(string)
}

type txnResp struct {
	ID               string `json:"id"`
	Payload          string `json:"payload"`
	PasskeyChallenge string `json:"passkeyChallenge"`
	Status           string `json:"status"`
}

func (e *env) newTxn(user string, amount int64) txnResp {
	var t txnResp
	if s := e.c.do("POST", "/v1/transactions", map[string]any{"userId": user, "amount": amount, "payee": "Sharma General Store",
		"payeeId": "sharma@okaxis", "purpose": "Groceries"}, &t); s != 200 {
		e.c.t.Fatalf("create txn: %d", s)
	}
	return t
}

func sign(dev *attesttest.Device, payload string) string {
	d := sha256.Sum256([]byte(payload))
	s, _ := ecdsa.SignASN1(rand.Reader, dev.Key, d[:])
	return b64.EncodeToString(s)
}

type decision struct {
	Approved bool     `json:"approved"`
	Reasons  []string `json:"reasons"`
	Count    int      `json:"categoryCount"`
	Error    string   `json:"error"`
}

func TestEndToEnd(t *testing.T) {
	e := setup(t)
	dev, devID := e.enrol("u-1")

	// 1. Attested biometric-bound device key: possession + inherence → approved.
	tx := e.newTxn("u-1", 1250_00)
	var d decision
	if s := e.c.do("POST", "/v1/transactions/"+tx.ID+"/verify", map[string]any{"deviceId": devID, "deviceSignature": sign(dev, tx.Payload)}, &d); s != 200 || !d.Approved || d.Count != 2 {
		t.Fatalf("approve: %d %+v", s, d)
	}
	// Replay of an approved transaction.
	if s := e.c.do("POST", "/v1/transactions/"+tx.ID+"/verify", map[string]any{"deviceId": devID, "deviceSignature": sign(dev, tx.Payload)}, &d); s != 409 {
		t.Errorf("replay: %d", s)
	}

	// 2. Signature over a different (tampered) amount is rejected.
	tx2 := e.newTxn("u-1", 50_00)
	tampered := strings.Replace(tx2.Payload, "amount=5000", "amount=500000", 1)
	e.c.do("POST", "/v1/transactions/"+tx2.ID+"/verify", map[string]any{"deviceId": devID, "deviceSignature": sign(dev, tampered)}, &d)
	if d.Approved || !strings.Contains(strings.Join(d.Reasons, ";"), "signature") {
		t.Errorf("tampered amount: %+v", d)
	}

	// 3. PIN + TOTP: knowledge + possession, but not bound to the txn → denied.
	if s := e.c.do("PUT", "/v1/users/u-1/pin", map[string]string{"pin": "1234"}, &d); s != 400 {
		t.Errorf("weak PIN accepted: %d", s)
	}
	e.c.do("PUT", "/v1/users/u-1/pin", map[string]string{"pin": "4719"}, nil)
	var enr struct {
		URI string `json:"otpauthUri"`
	}
	e.c.do("POST", "/v1/users/u-1/totp", nil, &enr)
	secret := totpSecret(t, enr.URI)
	code := func(offset int64) string {
		c, _ := totp.Code(secret, uint64(time.Now().Unix()/30+offset), totp.Default)
		return c
	}
	if s := e.c.do("POST", "/v1/users/u-1/totp/confirm", map[string]string{"code": code(-1)}, nil); s != 200 {
		t.Fatalf("totp confirm: %d", s)
	}
	tx3 := e.newTxn("u-1", 99_00)
	e.c.do("POST", "/v1/transactions/"+tx3.ID+"/verify", map[string]any{"pin": "4719", "totp": code(0)}, &d)
	if d.Approved || !strings.Contains(strings.Join(d.Reasons, ";"), "bound") {
		t.Errorf("PIN+TOTP: %+v", d)
	}
	// Same TOTP code again is a replay.
	e.c.do("POST", "/v1/transactions/"+tx3.ID+"/verify", map[string]any{"totp": code(0)}, &d)
	if !strings.Contains(strings.Join(d.Reasons, ";"), "reused") {
		t.Errorf("TOTP replay: %+v", d)
	}

	// 4. Wrong PINs exhaust the attempts; the transaction is then denied for good.
	tx4 := e.newTxn("u-1", 10_00)
	for i := 0; i < 3; i++ {
		e.c.do("POST", "/v1/transactions/"+tx4.ID+"/verify", map[string]any{"deviceId": devID, "deviceSignature": sign(dev, tx4.Payload), "pin": "0001"}, &d)
		if d.Approved {
			t.Fatal("wrong PIN approved")
		}
	}
	var st txnResp
	e.c.do("GET", "/v1/transactions/"+tx4.ID, nil, &st)
	if st.Status != "denied" {
		t.Errorf("after 3 attempts: %s", st.Status)
	}

	// 5. Concurrent verification of one transaction approves at most once.
	tx5 := e.newTxn("u-1", 20_00)
	var wg sync.WaitGroup
	var mu sync.Mutex
	approved := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var dd decision
			if e.c.do("POST", "/v1/transactions/"+tx5.ID+"/verify", map[string]any{"deviceId": devID, "deviceSignature": sign(dev, tx5.Payload)}, &dd) == 200 && dd.Approved {
				mu.Lock()
				approved++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if approved != 1 {
		t.Errorf("concurrent approvals: %d", approved)
	}

	// 6. A device from another user, a revoked device, and missing auth.
	other, otherID := e.enrol("u-2")
	tx6 := e.newTxn("u-1", 10_00)
	e.c.do("POST", "/v1/transactions/"+tx6.ID+"/verify", map[string]any{"deviceId": otherID, "deviceSignature": sign(other, tx6.Payload)}, &d)
	if d.Approved {
		t.Error("another user's device approved the payment")
	}
	e.c.do("DELETE", "/v1/users/u-1/devices/"+devID+"?reason=lost", nil, nil)
	tx7 := e.newTxn("u-1", 10_00)
	e.c.do("POST", "/v1/transactions/"+tx7.ID+"/verify", map[string]any{"deviceId": devID, "deviceSignature": sign(dev, tx7.Payload)}, &d)
	if d.Approved {
		t.Error("revoked device approved")
	}
	req, _ := http.NewRequest("POST", e.c.url+"/v1/transactions", strings.NewReader(`{}`))
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Errorf("no API key: %d", resp.StatusCode)
	}
	// Challenge reuse during enrolment.
	var ch struct {
		ChallengeID string `json:"challengeId"`
	}
	e.c.do("POST", "/v1/users/u-3/devices/challenge", nil, &ch)
	body := map[string]any{"challengeId": ch.ChallengeID, "label": "x", "format": "none", "publicKey": b64.EncodeToString(dev.SPKI)}
	e.c.do("POST", "/v1/users/u-3/devices", body, nil)
	if s := e.c.do("POST", "/v1/users/u-3/devices", body, nil); s != 400 {
		t.Errorf("challenge reuse: %d", s)
	}

	// 7. The audit log verifies and the evidence pack reflects the decisions.
	e.srv.Close()
	key := []byte{}
	fmt.Sscanf(e.auditK, "%x", &key)
	entries, res, err := audit.ReadAll(filepath.Join(e.dir, "data", "audit.jsonl"), key)
	if err != nil {
		t.Fatal(err)
	}
	var md bytes.Buffer
	if err := evidence.Write(&md, evidence.Input{Organisation: "Demo Bank", Entries: entries, Chain: res, Keyed: true,
		Policy: e.cfg.PolicyConfig(), Attestation: e.cfg.AttestationSummary(), Factors: e.cfg.Factors(),
		References: map[string]string{"AUTH-01": "Para (example)"}, Generated: time.Now()}); err != nil {
		t.Fatal(err)
	}
	out := md.String()
	for _, want := range []string{"| AUTH-01 |", "Para (example)", "2 approvals; 0 with fewer than 2 categories", "**Met**", "device_signature"} {
		if !strings.Contains(out, want) {
			t.Errorf("evidence pack missing %q\n%s", want, out)
		}
	}
	os.WriteFile(filepath.Join(os.TempDir(), "pramaan-evidence-sample.md"), md.Bytes(), 0o600)
}

func totpSecret(t *testing.T, uri string) []byte {
	t.Helper()
	i := strings.Index(uri, "secret=")
	s := uri[i+7:]
	if j := strings.IndexByte(s, '&'); j >= 0 {
		s = s[:j]
	}
	for len(s)%8 != 0 {
		s += "="
	}
	b, err := baseDecode(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func baseDecode(s string) ([]byte, error) { return base32.StdEncoding.DecodeString(s) }
