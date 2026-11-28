// Package store persists Pramaan state behind an interface.
//
// The bundled Memory store keeps everything in memory and, optionally,
// writes an AES-256-GCM encrypted snapshot to disk after every change. It is
// suitable for a single verifier instance. Multi-instance deployments should
// implement Store on their database; every method must be atomic, and Take*
// must be single-use under concurrency.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/pin"
	"github.com/Breaktroughf1/pramaan/server/internal/policy"
	"github.com/Breaktroughf1/pramaan/server/internal/totp"
	"github.com/Breaktroughf1/pramaan/server/internal/txn"
	"github.com/Breaktroughf1/pramaan/server/internal/webauthn"
)

// ErrNotFound is returned for unknown records.
var ErrNotFound = errors.New("store: not found")

// Challenge is a single-use server nonce.
type Challenge struct {
	ID        string    `json:"id"`
	UserID    string    `json:"userId"`
	Purpose   string    `json:"purpose"`
	Value     []byte    `json:"value"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Device is a bound device signing key.
type Device struct {
	ID            string    `json:"id"`
	UserID        string    `json:"userId"`
	Label         string    `json:"label"`
	Format        string    `json:"format"`
	SecurityLevel string    `json:"securityLevel"`
	UserAuthBound bool      `json:"userAuthBound"`
	BiometricOnly bool      `json:"biometricOnly"`
	VerifiedBoot  bool      `json:"verifiedBoot"`
	AppID         string    `json:"appId,omitempty"`
	PublicKey     []byte    `json:"publicKey"`
	CreatedAt     time.Time `json:"createdAt"`
	LastUsedAt    time.Time `json:"lastUsedAt,omitempty"`
	Status        string    `json:"status"`
}

// TOTPCred is a user's software token.
type TOTPCred struct {
	Secret   []byte      `json:"secret"`
	Config   totp.Config `json:"config"`
	LastStep int64       `json:"lastStep"`
	Active   bool        `json:"active"`
}

// User holds per-user factors.
type User struct {
	ID       string                `json:"id"`
	PIN      *pin.State            `json:"pin,omitempty"`
	TOTP     *TOTPCred             `json:"totp,omitempty"`
	Passkeys []webauthn.Credential `json:"passkeys,omitempty"`
}

// Txn is a transaction awaiting or after authentication.
type Txn struct {
	Txn       txn.Transaction  `json:"txn"`
	Status    string           `json:"status"` // pending, approved, denied, expired
	Attempts  int              `json:"attempts"`
	Decision  *policy.Decision `json:"decision,omitempty"`
	UpdatedAt time.Time        `json:"updatedAt"`
}

// Store is the persistence contract.
type Store interface {
	PutChallenge(Challenge) error
	TakeChallenge(id string) (Challenge, error) // returns and deletes
	PutDevice(Device) error
	GetDevice(id string) (Device, error)
	ListDevices(userID string) ([]Device, error)
	UpdateDevice(id string, fn func(*Device) error) error
	UpdateUser(id string, fn func(*User) error) error // creates the user if missing
	GetUser(id string) (User, error)
	PutTxn(Txn) error
	GetTxn(id string) (Txn, error)
	UpdateTxn(id string, fn func(*Txn) error) error
}

type snapshot struct {
	Challenges map[string]Challenge `json:"challenges"`
	Devices    map[string]Device    `json:"devices"`
	Users      map[string]User      `json:"users"`
	Txns       map[string]Txn       `json:"txns"`
}

// Memory is an in-memory Store with optional encrypted persistence.
type Memory struct {
	mu   sync.Mutex
	s    snapshot
	path string
	aead cipher.AEAD
}

// NewMemory creates a store. With path, state is loaded from and saved to an
// encrypted file; key must then be 32 bytes.
func NewMemory(path string, key []byte) (*Memory, error) {
	m := &Memory{s: snapshot{Challenges: map[string]Challenge{}, Devices: map[string]Device{},
		Users: map[string]User{}, Txns: map[string]Txn{}}, path: path}
	if path == "" {
		return m, nil
	}
	if len(key) != 32 {
		return nil, errors.New("store: a 32-byte encryption key is required for a persistent store")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if m.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	ns := m.aead.NonceSize()
	if len(data) < ns {
		return nil, errors.New("store: snapshot is corrupt")
	}
	plain, err := m.aead.Open(nil, data[:ns], data[ns:], []byte("pramaan-store-v1"))
	if err != nil {
		return nil, errors.New("store: cannot decrypt snapshot (wrong key or corrupted file)")
	}
	if err := json.Unmarshal(plain, &m.s); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return m, nil
}

func (m *Memory) persist() error {
	if m.path == "" {
		return nil
	}
	plain, err := json.Marshal(m.s)
	if err != nil {
		return err
	}
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := m.aead.Seal(nonce, nonce, plain, []byte("pramaan-store-v1"))
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".pramaan-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.path)
}

// PutChallenge stores a challenge.
func (m *Memory) PutChallenge(c Challenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, old := range m.s.Challenges { // opportunistic expiry
		if now.After(old.ExpiresAt) {
			delete(m.s.Challenges, id)
		}
	}
	m.s.Challenges[c.ID] = c
	return m.persist()
}

// TakeChallenge returns and deletes a challenge.
func (m *Memory) TakeChallenge(id string) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.s.Challenges[id]
	if !ok {
		return Challenge{}, ErrNotFound
	}
	delete(m.s.Challenges, id)
	return c, m.persist()
}

// PutDevice stores a device.
func (m *Memory) PutDevice(d Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.Devices[d.ID] = d
	return m.persist()
}

// GetDevice fetches a device.
func (m *Memory) GetDevice(id string) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.s.Devices[id]
	if !ok {
		return Device{}, ErrNotFound
	}
	return d, nil
}

// ListDevices lists a user's devices.
func (m *Memory) ListDevices(userID string) ([]Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Device{}
	for _, d := range m.s.Devices {
		if d.UserID == userID {
			out = append(out, d)
		}
	}
	return out, nil
}

// UpdateDevice applies fn atomically.
func (m *Memory) UpdateDevice(id string, fn func(*Device) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.s.Devices[id]
	if !ok {
		return ErrNotFound
	}
	if err := fn(&d); err != nil {
		return err
	}
	m.s.Devices[id] = d
	return m.persist()
}

// UpdateUser applies fn atomically, creating the user if needed.
func (m *Memory) UpdateUser(id string, fn func(*User) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.s.Users[id]
	if !ok {
		u = User{ID: id}
	}
	if err := fn(&u); err != nil {
		// Persist partial state changes the callback wants kept (e.g. PIN
		// failure counters) by returning a KeepError.
		var keep *KeepError
		if errors.As(err, &keep) {
			m.s.Users[id] = u
			if perr := m.persist(); perr != nil {
				return perr
			}
			return keep.Err
		}
		return err
	}
	m.s.Users[id] = u
	return m.persist()
}

// KeepError makes UpdateUser/UpdateTxn save the modified record and then
// return Err.
type KeepError struct{ Err error }

func (k *KeepError) Error() string { return k.Err.Error() }
func (k *KeepError) Unwrap() error { return k.Err }

// GetUser fetches a user.
func (m *Memory) GetUser(id string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.s.Users[id]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

// PutTxn stores a transaction.
func (m *Memory) PutTxn(t Txn) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.s.Txns[t.Txn.ID]; dup {
		return errors.New("store: duplicate transaction id")
	}
	m.s.Txns[t.Txn.ID] = t
	return m.persist()
}

// GetTxn fetches a transaction.
func (m *Memory) GetTxn(id string) (Txn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.s.Txns[id]
	if !ok {
		return Txn{}, ErrNotFound
	}
	return t, nil
}

// UpdateTxn applies fn atomically.
func (m *Memory) UpdateTxn(id string, fn func(*Txn) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.s.Txns[id]
	if !ok {
		return ErrNotFound
	}
	if err := fn(&t); err != nil {
		var keep *KeepError
		if errors.As(err, &keep) {
			m.s.Txns[id] = t
			if perr := m.persist(); perr != nil {
				return perr
			}
			return keep.Err
		}
		return err
	}
	m.s.Txns[id] = t
	return m.persist()
}
