package cbor

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Examples from RFC 8949 Appendix A.
func TestDecode(t *testing.T) {
	cases := []struct {
		in   string
		want any
	}{
		{"00", int64(0)}, {"17", int64(23)}, {"1818", int64(24)}, {"1903e8", int64(1000)},
		{"20", int64(-1)}, {"3903e7", int64(-1000)}, {"f4", false}, {"f5", true}, {"f6", nil},
		{"6449455446", "IETF"}, {"4401020304", []byte{1, 2, 3, 4}},
	}
	for _, c := range cases {
		got, err := DecodeAll(h(c.in))
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if b, ok := c.want.([]byte); ok {
			if !bytes.Equal(got.([]byte), b) {
				t.Errorf("%s: %v", c.in, got)
			}
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %#v want %#v", c.in, got, c.want)
		}
	}
	// {1: 2, 3: [4, 5]}  →  a2 01 02 03 82 04 05
	v, err := DecodeAll(h("a201020382040" + "5"))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(Map)
	if m[int64(1)] != int64(2) || len(m[int64(3)].([]any)) != 2 {
		t.Errorf("map: %#v", m)
	}
}

func TestRejects(t *testing.T) {
	for name, in := range map[string]string{
		"indefinite array": "9f0102ff",
		"float":            "f93c00",
		"tag":              "c11a514b67b0",
		"duplicate key":    "a201020103",
		"truncated":        "4401",
		"non-minimal":      "1801",
		"trailing":         "0000",
		"huge length":      "5bffffffffffffffff",
	} {
		if _, err := DecodeAll(h(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDecodeRest(t *testing.T) {
	v, rest, err := Decode(h("a10102ff"))
	if err != nil || len(rest) != 1 || rest[0] != 0xff || v.(Map)[int64(1)] != int64(2) {
		t.Fatalf("decode rest: %v %x", err, rest)
	}
}
