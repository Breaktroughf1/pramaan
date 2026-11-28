package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestChainAndTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	key := []byte("test-key-32-bytes-long-000000000")
	clock := time.Unix(1_800_000_000, 0)
	l, err := Open(path, key, func() time.Time { clock = clock.Add(time.Second); return clock })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := l.Append("txn.decision", map[string]any{"approved": i%2 == 0, "amount": 1000 * i, "factors": []string{"device", "pin"}}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	// Reopen continues the chain.
	l, err = Open(path, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("device.registered", map[string]any{"device": "d1"}); err != nil {
		t.Fatal(err)
	}
	head, seq := l.Head()
	l.Close()
	if seq != 6 {
		t.Fatalf("seq %d", seq)
	}

	data, _ := os.ReadFile(path)
	res, err := Verify(bytes.NewReader(data), key)
	if err != nil || res.Entries != 6 || res.Head != head || res.ByType["txn.decision"] != 5 {
		t.Fatalf("verify: %v %+v", err, res)
	}
	if _, err := Verify(bytes.NewReader(data), []byte("wrong")); err == nil {
		t.Error("wrong key verified")
	}
	tampered := strings.Replace(string(data), `"approved":false`, `"approved":true`, 1)
	if _, err := Verify(strings.NewReader(tampered), key); err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Errorf("tamper not detected at entry 2: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	dropped := strings.Join(append(lines[:2], lines[3:]...), "\n")
	if _, err := Verify(strings.NewReader(dropped), key); err == nil {
		t.Error("deleted entry not detected")
	}
	os.WriteFile(path, []byte(tampered), 0o600)
	if _, err := Open(path, key, nil); err == nil {
		t.Error("Open accepted a tampered log")
	}
}
