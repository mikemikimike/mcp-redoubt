package store

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"go.etcd.io/bbolt"
)

var (
	pinsBucket        = []byte("pins")
	idempotencyBucket = []byte("idempotency")
)

// IdempotencyState tracks the execution lifecycle of a canonicalized tool call.
type IdempotencyState string

const (
	IdempotencyInFlight  IdempotencyState = "in_flight"
	IdempotencyCompleted IdempotencyState = "completed"
)

// IdempotencyRecord is stored for duplicate detection and safe cached replay.
type IdempotencyRecord struct {
	State     IdempotencyState `json:"state"`
	Response  json.RawMessage  `json:"response,omitempty"`
	ExpiresAt time.Time        `json:"expires_at"`
}

// Store abstracts persistent state for tool schema pinning and idempotency windows.
type Store interface {
	GetPin(toolName string) (string, bool, error)
	PutPin(toolName, hash string) error
	// PutPinIfAbsent returns the current hash and whether this call inserted it.
	// An existing pin is never overwritten, even by a conflicting hash.
	PutPinIfAbsent(toolName, hash string) (existing string, inserted bool, err error)
	ListPins() (map[string]string, error)
	DeletePin(toolName string) error

	AcquireIdempotency(key string, now time.Time, ttl time.Duration) (IdempotencyRecord, bool, error)
	CompleteIdempotency(key string, response json.RawMessage, now time.Time, ttl time.Duration) error
	ReleaseIdempotency(key string) error
	Close() error
}

// MemoryStore is an in-memory Store adapter for deterministic unit tests and ephemeral runs.
type MemoryStore struct {
	mu          sync.RWMutex
	pins        map[string]string
	idempotency map[string]IdempotencyRecord
}

// NewMemoryStore creates an empty thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		pins:        make(map[string]string),
		idempotency: make(map[string]IdempotencyRecord),
	}
}

func (m *MemoryStore) GetPin(toolName string) (string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h, ok := m.pins[toolName]
	return h, ok, nil
}

func (m *MemoryStore) PutPin(toolName, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pins[toolName] = hash
	return nil
}

func (m *MemoryStore) PutPinIfAbsent(toolName, hash string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, found := m.pins[toolName]; found {
		return existing, false, nil
	}
	m.pins[toolName] = hash
	return hash, true, nil
}

func (m *MemoryStore) ListPins() (map[string]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.pins))
	for k, v := range m.pins {
		out[k] = v
	}
	return out, nil
}

func (m *MemoryStore) DeletePin(toolName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pins, toolName)
	return nil
}

func (m *MemoryStore) AcquireIdempotency(key string, now time.Time, ttl time.Duration) (IdempotencyRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.idempotency[key]; ok && now.Before(existing.ExpiresAt) {
		return existing, false, nil
	}
	rec := IdempotencyRecord{
		State:     IdempotencyInFlight,
		ExpiresAt: now.Add(ttl),
	}
	m.idempotency[key] = rec
	return rec, true, nil
}

func (m *MemoryStore) CompleteIdempotency(key string, response json.RawMessage, now time.Time, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cp := make(json.RawMessage, len(response))
	copy(cp, response)
	m.idempotency[key] = IdempotencyRecord{
		State:     IdempotencyCompleted,
		Response:  cp,
		ExpiresAt: now.Add(ttl),
	}
	return nil
}

func (m *MemoryStore) ReleaseIdempotency(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.idempotency, key)
	return nil
}

func (m *MemoryStore) Close() error { return nil }

// BoltStore persists pins and idempotency keys in an embedded CGO-free bbolt database.
type BoltStore struct {
	db *bbolt.DB
}

// OpenBoltStore opens or creates a bbolt database at path with owner-only permissions (0600).
func OpenBoltStore(path string) (*BoltStore, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt %q: %w", path, err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if _, berr := tx.CreateBucketIfNotExists(pinsBucket); berr != nil {
			return berr
		}
		_, berr := tx.CreateBucketIfNotExists(idempotencyBucket)
		return berr
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init bbolt buckets: %w", err)
	}
	return &BoltStore{db: db}, nil
}

func (b *BoltStore) GetPin(toolName string) (string, bool, error) {
	var hash string
	var found bool
	err := b.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(pinsBucket).Get([]byte(toolName))
		if v != nil {
			hash = string(v)
			found = true
		}
		return nil
	})
	return hash, found, err
}

func (b *BoltStore) PutPin(toolName, hash string) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(pinsBucket).Put([]byte(toolName), []byte(hash))
	})
}

func (b *BoltStore) PutPinIfAbsent(toolName, hash string) (string, bool, error) {
	var existing string
	var inserted bool
	err := b.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(pinsBucket)
		if value := bucket.Get([]byte(toolName)); value != nil {
			existing = string(value)
			return nil
		}
		if err := bucket.Put([]byte(toolName), []byte(hash)); err != nil {
			return err
		}
		existing, inserted = hash, true
		return nil
	})
	return existing, inserted, err
}

func (b *BoltStore) ListPins() (map[string]string, error) {
	out := make(map[string]string)
	err := b.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(pinsBucket).ForEach(func(k, v []byte) error {
			out[string(k)] = string(v)
			return nil
		})
	})
	return out, err
}

func (b *BoltStore) DeletePin(toolName string) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(pinsBucket).Delete([]byte(toolName))
	})
}

func (b *BoltStore) AcquireIdempotency(key string, now time.Time, ttl time.Duration) (IdempotencyRecord, bool, error) {
	var out IdempotencyRecord
	var acquired bool

	err := b.db.Update(func(tx *bbolt.Tx) error {
		bkt := tx.Bucket(idempotencyBucket)
		if raw := bkt.Get([]byte(key)); raw != nil {
			var existing IdempotencyRecord
			if err := json.Unmarshal(raw, &existing); err == nil && now.Before(existing.ExpiresAt) {
				out = existing
				acquired = false
				return nil
			}
		}

		rec := IdempotencyRecord{
			State:     IdempotencyInFlight,
			ExpiresAt: now.Add(ttl),
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := bkt.Put([]byte(key), encoded); err != nil {
			return err
		}
		out = rec
		acquired = true
		return nil
	})
	return out, acquired, err
}

func (b *BoltStore) CompleteIdempotency(key string, response json.RawMessage, now time.Time, ttl time.Duration) error {
	rec := IdempotencyRecord{
		State:     IdempotencyCompleted,
		Response:  response,
		ExpiresAt: now.Add(ttl),
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal idempotency record: %w", err)
	}
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(idempotencyBucket).Put([]byte(key), encoded)
	})
}

func (b *BoltStore) ReleaseIdempotency(key string) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(idempotencyBucket).Delete([]byte(key))
	})
}

func (b *BoltStore) Close() error {
	if b.db == nil {
		return nil
	}
	return b.db.Close()
}
