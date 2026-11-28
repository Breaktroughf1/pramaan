package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAndroidConfigFailsClosed(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]struct{ android, want string }{
		"no signers":     {`{"rootsFile":"r.pem","packages":["in.demobank.app"],"revocationsFile":"s.json"}`, "android.signers"},
		"no revocations": {`{"rootsFile":"r.pem","packages":["in.demobank.app"],"signers":["ab"]}`, "android.revocationsFile"},
	}
	for name, c := range cases {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := os.WriteFile(p, []byte(`{"organisation":"Demo","android":`+c.android+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error naming %s", name, err, c.want)
		}
	}
}
