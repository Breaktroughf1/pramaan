// Package audit writes a tamper-evident, hash-chained log of authentication
// events. It is the raw evidence behind the compliance report.
//
// Each line is a JSON entry whose "hash" is HMAC-SHA256(key, prev || body),
// where body is the entry serialised without "hash". Without a key, plain
// SHA-256 is used, which detects accidental corruption and partial edits but
// not a full rewrite by someone with write access. Configure a key, and
// export the head hash to a separate system periodically.
package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"sync"
	"time"
)

// Entry is one audit record.
type Entry struct {
	Seq  int64          `json:"seq"`
	Time string         `json:"time"`
	Type string         `json:"type"`
	Data map[string]any `json:"data"`
	Prev string         `json:"prev"`
	Hash string         `json:"hash,omitempty"`
}

// Log appends entries to a file.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	key  []byte
	seq  int64
	head string
	now  func() time.Time
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func mac(key []byte) hash.Hash {
	if len(key) == 0 {
		return sha256.New()
	}
	return hmac.New(sha256.New, key)
}

func digest(key []byte, e Entry) (string, error) {
	e.Hash = ""
	body, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := mac(key)
	h.Write([]byte(e.Prev))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Open opens (or creates) path, verifying the existing chain first.
func Open(path string, key []byte, now func() time.Time) (*Log, error) {
	if now == nil {
		now = time.Now
	}
	l := &Log{key: key, head: genesis, now: now}
	if f, err := os.Open(path); err == nil {
		res, err := Verify(f, key)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("audit log %s: %w", path, err)
		}
		l.seq, l.head = res.Entries, res.Head
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

// Append writes an entry and syncs it to disk.
func (l *Log) Append(typ string, data map[string]any) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{Seq: l.seq + 1, Time: l.now().UTC().Format(time.RFC3339Nano), Type: typ, Data: data, Prev: l.head}
	// Round-trip data through JSON so the stored form hashes identically on
	// verification (numbers, nested types).
	raw, err := json.Marshal(e.Data)
	if err != nil {
		return Entry{}, err
	}
	e.Data = nil
	if err := json.Unmarshal(raw, &e.Data); err != nil {
		return Entry{}, err
	}
	if e.Hash, err = digest(l.key, e); err != nil {
		return Entry{}, err
	}
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return Entry{}, err
	}
	if err := l.f.Sync(); err != nil {
		return Entry{}, err
	}
	l.seq, l.head = e.Seq, e.Hash
	return e, nil
}

// Head returns the latest hash and sequence number.
func (l *Log) Head() (string, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head, l.seq
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

// Result summarises a verified log.
type Result struct {
	Entries int64
	Head    string
	ByType  map[string]int
	First   string
	Last    string
}

// Verify checks every entry's chain link and hash.
func Verify(r io.Reader, key []byte) (Result, error) {
	res := Result{Head: genesis, ByType: map[string]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return res, fmt.Errorf("entry %d: %w", res.Entries+1, err)
		}
		if e.Seq != res.Entries+1 {
			return res, fmt.Errorf("entry %d: sequence is %d", res.Entries+1, e.Seq)
		}
		if e.Prev != res.Head {
			return res, fmt.Errorf("entry %d: chain broken (prev does not match)", e.Seq)
		}
		want, err := digest(key, e)
		if err != nil {
			return res, err
		}
		if !hmac.Equal([]byte(want), []byte(e.Hash)) {
			return res, fmt.Errorf("entry %d: hash mismatch (modified, or wrong key)", e.Seq)
		}
		res.Entries, res.Head = e.Seq, e.Hash
		res.ByType[e.Type]++
		if res.First == "" {
			res.First = e.Time
		}
		res.Last = e.Time
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// ReadAll returns every entry of a verified log.
func ReadAll(path string, key []byte) ([]Entry, Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, Result{}, err
	}
	defer f.Close()
	res, err := Verify(f, key)
	if err != nil {
		return nil, res, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, res, err
	}
	var out []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var e Entry
		if len(sc.Bytes()) > 0 {
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				return nil, res, err
			}
			out = append(out, e)
		}
	}
	return out, res, sc.Err()
}

// ErrNoKey is returned when a keyed log is verified without a key.
var ErrNoKey = errors.New("audit: log requires its HMAC key")
