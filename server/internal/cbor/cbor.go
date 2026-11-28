// Package cbor is a minimal, strict CBOR (RFC 8949) decoder for WebAuthn and
// App Attest structures: definite lengths only, bounded depth and size.
package cbor

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Limits.
const (
	MaxDepth = 16
	MaxItems = 4096
)

// Map is a decoded CBOR map. Keys are int64 or string.
type Map map[any]any

var errTrunc = errors.New("cbor: truncated input")

// Decode decodes one item and returns it with the remaining bytes.
func Decode(b []byte) (any, []byte, error) {
	d := &decoder{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, nil, err
	}
	return v, d.b[d.off:], nil
}

// DecodeAll decodes exactly one item and rejects trailing bytes.
func DecodeAll(b []byte) (any, error) {
	v, rest, err := Decode(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("cbor: trailing bytes")
	}
	return v, nil
}

type decoder struct {
	b     []byte
	off   int
	items int
}

func (d *decoder) need(n uint64) error {
	if n > uint64(len(d.b)-d.off) { //nolint:gosec // off never exceeds len
		return errTrunc
	}
	return nil
}

func (d *decoder) head() (major byte, arg uint64, err error) {
	if err := d.need(1); err != nil {
		return 0, 0, err
	}
	ib := d.b[d.off]
	d.off++
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info == 24:
		if err := d.need(1); err != nil {
			return 0, 0, err
		}
		v := uint64(d.b[d.off])
		d.off++
		if v < 24 {
			return 0, 0, errors.New("cbor: non-minimal integer encoding")
		}
		return major, v, nil
	case info == 25:
		if err := d.need(2); err != nil {
			return 0, 0, err
		}
		v := uint64(binary.BigEndian.Uint16(d.b[d.off:]))
		d.off += 2
		return major, v, nil
	case info == 26:
		if err := d.need(4); err != nil {
			return 0, 0, err
		}
		v := uint64(binary.BigEndian.Uint32(d.b[d.off:]))
		d.off += 4
		return major, v, nil
	case info == 27:
		if err := d.need(8); err != nil {
			return 0, 0, err
		}
		v := binary.BigEndian.Uint64(d.b[d.off:])
		d.off += 8
		return major, v, nil
	}
	return 0, 0, errors.New("cbor: indefinite lengths and reserved values are not supported")
}

func (d *decoder) item(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errors.New("cbor: nesting too deep")
	}
	d.items++
	if d.items > MaxItems {
		return nil, errors.New("cbor: too many items")
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > math.MaxInt64 {
			return nil, errors.New("cbor: integer overflow")
		}
		return int64(arg), nil
	case 1:
		if arg > math.MaxInt64 {
			return nil, errors.New("cbor: integer overflow")
		}
		return -1 - int64(arg), nil
	case 2, 3:
		if err := d.need(arg); err != nil {
			return nil, err
		}
		n := int(arg) //nolint:gosec // need(arg) bounds arg by len(d.b)-d.off
		v := d.b[d.off : d.off+n]
		d.off += n
		if major == 3 {
			return string(v), nil
		}
		return append([]byte(nil), v...), nil
	case 4:
		if arg > MaxItems {
			return nil, errors.New("cbor: array too long")
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > MaxItems {
			return nil, errors.New("cbor: map too long")
		}
		out := Map{}
		for i := uint64(0); i < arg; i++ {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, fmt.Errorf("cbor: unsupported map key type %T", k)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("cbor: duplicate map key %v", k)
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 6:
		return nil, errors.New("cbor: tags are not supported")
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
		return nil, errors.New("cbor: floats and simple values are not supported")
	}
	return nil, errors.New("cbor: unreachable")
}

// Bytes returns a byte-string member.
func (m Map) Bytes(k any) ([]byte, bool) { v, ok := m[k].([]byte); return v, ok }

// Int returns an integer member.
func (m Map) Int(k any) (int64, bool) { v, ok := m[k].(int64); return v, ok }

// Str returns a text member.
func (m Map) Str(k any) (string, bool) { v, ok := m[k].(string); return v, ok }
