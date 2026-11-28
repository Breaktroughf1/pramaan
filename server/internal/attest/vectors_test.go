package attest

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// Shared with the Dart package so iOS clients bind the Secure Enclave key
// identically.
const appAttestVectors = "../../../testdata/vectors/appattest.json"

type cdhCase struct {
	Challenge      string `json:"challenge"`
	SPKI           string `json:"spki"`
	ClientDataHash string `json:"clientDataHash"`
}

func TestClientDataHashVectors(t *testing.T) {
	enc := base64.RawURLEncoding
	if os.Getenv("UPDATE_VECTORS") == "1" {
		cases := []cdhCase{}
		for _, c := range [][2][]byte{
			{[]byte("0123456789abcdef0123456789abcdef"), []byte("spki-bytes-example")},
			{make([]byte, 32), []byte{0x30, 0x59, 0x30, 0x13}},
		} {
			cases = append(cases, cdhCase{enc.EncodeToString(c[0]), enc.EncodeToString(c[1]), enc.EncodeToString(ClientDataHash(c[0], c[1]))})
		}
		b, _ := json.MarshalIndent(map[string]any{"note": "clientDataHash = SHA-256(\"pramaan-appattest-v1\" || challenge || spki)", "cases": cases}, "", "  ")
		if err := os.WriteFile(appAttestVectors, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(appAttestVectors)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []cdhCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		ch, _ := enc.DecodeString(c.Challenge)
		sp, _ := enc.DecodeString(c.SPKI)
		if got := enc.EncodeToString(ClientDataHash(ch, sp)); got != c.ClientDataHash {
			t.Errorf("clientDataHash mismatch: %s", got)
		}
	}
}
