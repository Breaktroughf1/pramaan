package txn

import (
	"strings"
	"testing"
)

func sample() Transaction {
	return Transaction{ID: "txn_01", Nonce: "AAECAwQFBgcICQoLDA0ODw", UserID: "u-42", Amount: 1250000,
		Currency: "INR", Payee: "Sharma General Store", PayeeID: "sharma@okaxis", Purpose: "Groceries",
		IssuedAt: 1764200000, ExpiresAt: 1764200300}
}

func TestCanonicalRoundTrip(t *testing.T) {
	tx := sample()
	if err := tx.Validate(); err != nil {
		t.Fatal(err)
	}
	want := "PRAMAAN-TXN-1\nid=txn_01\nnonce=AAECAwQFBgcICQoLDA0ODw\nuser=u-42\namount=1250000\ncurrency=INR\npayee=Sharma General Store\npayee_id=sharma@okaxis\npurpose=Groceries\nissued=1764200000\nexpires=1764200300\n"
	if got := string(tx.Canonical()); got != want {
		t.Fatalf("canonical:\n%q\nwant\n%q", got, want)
	}
	back, err := Parse([]byte(want))
	if err != nil || back != tx {
		t.Fatalf("parse: %v %+v", err, back)
	}
}

func TestRejectsDisplaySpoofing(t *testing.T) {
	for name, payee := range map[string]string{
		"rtl override":   "Shop \u202e000,01 ₹",
		"zero width":     "Sharma\u200b Store",
		"newline inject": "Shop\namount=1",
		"control":        "Shop\x07",
		"leading space":  " Shop",
		"too long":       strings.Repeat("a", 141),
	} {
		tx := sample()
		tx.Payee = payee
		if err := tx.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	tx := sample()
	tx.Payee = "शर्मा जनरल स्टोर" // Devanagari is fine
	if err := tx.Validate(); err != nil {
		t.Errorf("Hindi payee rejected: %v", err)
	}
}

func TestParseRejectsNonCanonical(t *testing.T) {
	good := string(sample().Canonical())
	for name, s := range map[string]string{
		"no trailing newline": strings.TrimSuffix(good, "\n"),
		"reordered":           strings.Replace(strings.Replace(good, "user=u-42\namount=1250000", "amount=1250000\nuser=u-42", 1), "", "", 1),
		"leading zero amount": strings.Replace(good, "amount=1250000", "amount=01250000", 1),
		"extra line":          good + "x=y\n",
		"wrong magic":         strings.Replace(good, "PRAMAAN-TXN-1", "PRAMAAN-TXN-2", 1),
		"crlf":                strings.ReplaceAll(good, "\n", "\r\n"),
		"short nonce":         strings.Replace(good, "AAECAwQFBgcICQoLDA0ODw", "AAEC", 1),
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
