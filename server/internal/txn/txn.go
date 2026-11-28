// Package txn defines the canonical transaction payload that a user approves
// on screen and the device key signs.
//
// The format is deliberately not JSON: a fixed sequence of "key=value" lines
// in a fixed order, so every implementation (Go server, Dart client, Kotlin,
// Swift) produces identical bytes without a canonicalisation library.
//
//	PRAMAAN-TXN-1
//	id=<txn id>
//	nonce=<base64url, >=16 bytes>
//	user=<user id>
//	amount=<integer, minor units (paise)>
//	currency=<ISO 4217>
//	payee=<display name>
//	payee_id=<VPA / masked account>
//	purpose=<short purpose text>
//	issued=<unix seconds>
//	expires=<unix seconds>
//
// Each line ends with "\n". Values must not contain control characters,
// bidirectional overrides or zero-width characters: such values are
// rejected, never escaped, so what the user sees is exactly what is signed.
package txn

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Magic is the first line of every payload.
const Magic = "PRAMAAN-TXN-1"

// Limits.
const (
	MaxText       = 140
	MaxAmount     = 1_000_000_000_000 // 10^12 minor units
	MinNonceBytes = 16
)

// Transaction is a payment awaiting authentication.
type Transaction struct {
	ID        string `json:"id"`
	Nonce     string `json:"nonce"`
	UserID    string `json:"user"`
	Amount    int64  `json:"amount"`
	Currency  string `json:"currency"`
	Payee     string `json:"payee"`
	PayeeID   string `json:"payeeId"`
	Purpose   string `json:"purpose"`
	IssuedAt  int64  `json:"issued"`
	ExpiresAt int64  `json:"expires"`
}

var (
	idRe       = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	currencyRe = regexp.MustCompile(`^[A-Z]{3}$`)
	fieldOrder = []string{"id", "nonce", "user", "amount", "currency", "payee", "payee_id", "purpose", "issued", "expires"}
)

// Validate checks every field.
func (t Transaction) Validate() error {
	if !idRe.MatchString(t.ID) {
		return errors.New("txn: id must be 1-64 chars of [A-Za-z0-9_.:-]")
	}
	if !idRe.MatchString(t.UserID) {
		return errors.New("txn: user must be 1-64 chars of [A-Za-z0-9_.:-]")
	}
	nb, err := base64.RawURLEncoding.DecodeString(t.Nonce)
	if err != nil || len(nb) < MinNonceBytes {
		return fmt.Errorf("txn: nonce must be base64url (no padding) of at least %d bytes", MinNonceBytes)
	}
	if t.Amount <= 0 || t.Amount > MaxAmount {
		return errors.New("txn: amount must be a positive integer in minor units")
	}
	if !currencyRe.MatchString(t.Currency) {
		return errors.New("txn: currency must be an ISO 4217 code")
	}
	for name, v := range map[string]string{"payee": t.Payee, "payee_id": t.PayeeID, "purpose": t.Purpose} {
		if err := CheckText(v); err != nil {
			return fmt.Errorf("txn: %s: %w", name, err)
		}
	}
	if strings.TrimSpace(t.Payee) == "" {
		return errors.New("txn: payee is required")
	}
	if t.IssuedAt <= 0 || t.ExpiresAt <= t.IssuedAt {
		return errors.New("txn: expires must be after issued")
	}
	return nil
}

// CheckText rejects text that could render differently from its bytes.
func CheckText(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("not valid UTF-8")
	}
	if utf8.RuneCountInString(s) > MaxText {
		return fmt.Errorf("longer than %d characters", MaxText)
	}
	if s != strings.TrimSpace(s) {
		return errors.New("leading or trailing whitespace")
	}
	for _, r := range s {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0:
			return fmt.Errorf("control character U+%04X", r)
		case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2060 && r <= 0x2069,
			r == 0xfeff, r == 0x061c, r == 0x00ad, r >= 0xe0000 && r <= 0xe007f, r >= 0xfff9 && r <= 0xfffb:
			return fmt.Errorf("invisible or bidirectional control character U+%04X", r)
		}
	}
	return nil
}

// Canonical returns the bytes to be signed. It panics only on programmer
// error; call Validate first.
func (t Transaction) Canonical() []byte {
	var b bytes.Buffer
	b.WriteString(Magic + "\n")
	vals := t.values()
	for _, k := range fieldOrder {
		b.WriteString(k + "=" + vals[k] + "\n")
	}
	return b.Bytes()
}

func (t Transaction) values() map[string]string {
	return map[string]string{
		"id": t.ID, "nonce": t.Nonce, "user": t.UserID,
		"amount": strconv.FormatInt(t.Amount, 10), "currency": t.Currency,
		"payee": t.Payee, "payee_id": t.PayeeID, "purpose": t.Purpose,
		"issued": strconv.FormatInt(t.IssuedAt, 10), "expires": strconv.FormatInt(t.ExpiresAt, 10),
	}
}

// Parse decodes and validates a canonical payload. Any deviation from the
// canonical form (order, extra lines, missing newline) is rejected.
func Parse(b []byte) (Transaction, error) {
	s := string(b)
	if !strings.HasSuffix(s, "\n") {
		return Transaction{}, errors.New("txn: payload must end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != len(fieldOrder)+1 || lines[0] != Magic {
		return Transaction{}, errors.New("txn: not a " + Magic + " payload")
	}
	vals := map[string]string{}
	for i, k := range fieldOrder {
		key, val, ok := strings.Cut(lines[i+1], "=")
		if !ok || key != k {
			return Transaction{}, fmt.Errorf("txn: line %d must be %q", i+2, k+"=…")
		}
		vals[k] = val
	}
	amount, err := strconv.ParseInt(vals["amount"], 10, 64)
	if err != nil || strconv.FormatInt(amount, 10) != vals["amount"] {
		return Transaction{}, errors.New("txn: amount is not a canonical integer")
	}
	issued, err1 := strconv.ParseInt(vals["issued"], 10, 64)
	expires, err2 := strconv.ParseInt(vals["expires"], 10, 64)
	if err1 != nil || err2 != nil {
		return Transaction{}, errors.New("txn: issued/expires are not integers")
	}
	t := Transaction{ID: vals["id"], Nonce: vals["nonce"], UserID: vals["user"], Amount: amount,
		Currency: vals["currency"], Payee: vals["payee"], PayeeID: vals["payee_id"], Purpose: vals["purpose"],
		IssuedAt: issued, ExpiresAt: expires}
	if err := t.Validate(); err != nil {
		return Transaction{}, err
	}
	if !bytes.Equal(t.Canonical(), b) {
		return Transaction{}, errors.New("txn: payload is not in canonical form")
	}
	return t, nil
}

// FormatAmount renders minor units for display. INR uses Indian digit
// grouping (₹12,34,567.89); other currencies use groups of three.
func FormatAmount(amount int64, currency string) string {
	neg := amount < 0
	if neg {
		amount = -amount
	}
	whole, frac := amount/100, amount%100
	digits := strconv.FormatInt(whole, 10)
	var groups []string
	if currency == "INR" && len(digits) > 3 {
		head, tail := digits[:len(digits)-3], digits[len(digits)-3:]
		for len(head) > 2 {
			groups = append([]string{head[len(head)-2:]}, groups...)
			head = head[:len(head)-2]
		}
		groups = append(append([]string{head}, groups...), tail)
	} else {
		for len(digits) > 3 {
			groups = append([]string{digits[len(digits)-3:]}, groups...)
			digits = digits[:len(digits)-3]
		}
		groups = append([]string{digits}, groups...)
	}
	sign := ""
	if neg {
		sign = "-"
	}
	num := fmt.Sprintf("%s%s.%02d", sign, strings.Join(groups, ","), frac)
	if currency == "INR" {
		return "₹" + num
	}
	return currency + " " + num
}
