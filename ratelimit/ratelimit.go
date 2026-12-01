// Package ratelimit is an in-memory, per-key token-bucket rate limiter
// (golang.org/x/time/rate) backed by a pruned, size-capped map. Use one Store
// per policy: per-IP HTTP limiting, per-user HTTP limiting, per-actor push
// throttling, per-reporter abuse limiting, etc.
//
// State is per-process: correct for a single backend replica. Running several
// replicas behind a load balancer multiplies the effective limit by the
// replica count.
package ratelimit

import (
	"container/list"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// DefaultMaxEntries hard-caps map growth between prune ticks — a burst of many
// distinct keys (e.g. spoofed X-Forwarded-For values) could otherwise grow the
// map faster than it's pruned.
const DefaultMaxEntries = 50_000

const (
	pruneEvery = 2 * time.Minute
	idleAfter  = 5 * time.Minute
)

type entry struct {
	key      string
	limiter  *rate.Limiter
	lastSeen time.Time
}

// Store is a set of independent token buckets, one per key, all sharing the
// same rps/burst configuration.
type Store struct {
	mu sync.Mutex
	// entries indexes lru by key. lru holds *entry values, most recently
	// seen at the front, so evicting the least recently seen key is O(1):
	// a flood of distinct keys must not turn every request into a scan of
	// the whole map under the mutex.
	entries    map[string]*list.Element
	lru        *list.List
	rps        rate.Limit
	burst      int
	maxEntries int
	now        func() time.Time
}

type Option func(*Store)

// WithMaxEntries overrides DefaultMaxEntries (n <= 0 keeps the default).
func WithMaxEntries(n int) Option {
	return func(s *Store) {
		if n > 0 {
			s.maxEntries = n
		}
	}
}

// WithClock injects a clock (tests).
func WithClock(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// NewStore creates a Store allowing rps sustained requests per second per key
// with bursts up to burst, and starts its background pruning goroutine (idle
// keys are dropped after 5 minutes). Stores are meant to be created once at
// startup and live for the process lifetime.
func NewStore(rps float64, burst int, opts ...Option) *Store {
	s := newStore(rps, burst, opts...)
	go s.pruneLoop()
	return s
}

// PerMinute is NewStore with a per-minute rate.
func PerMinute(n float64, burst int, opts ...Option) *Store {
	return NewStore(n/60, burst, opts...)
}

func newStore(rps float64, burst int, opts ...Option) *Store {
	s := &Store{
		entries:    make(map[string]*list.Element),
		lru:        list.New(),
		rps:        rate.Limit(rps),
		burst:      burst,
		maxEntries: DefaultMaxEntries,
		now:        time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

func (s *Store) pruneLoop() {
	t := time.NewTicker(pruneEvery)
	defer t.Stop()
	for range t.C {
		s.prune()
	}
}

func (s *Store) prune() {
	cutoff := s.now().Add(-idleAfter)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, el := range s.entries {
		if el.Value.(*entry).lastSeen.Before(cutoff) {
			s.lru.Remove(el)
			delete(s.entries, k)
		}
	}
}

// Allow reports whether the caller identified by key may proceed right now,
// consuming one token from key's bucket if so. Safe for concurrent use.
func (s *Store) Allow(key string) bool {
	now := s.now()
	s.mu.Lock()
	var e *entry
	if el, ok := s.entries[key]; ok {
		e = el.Value.(*entry)
		s.lru.MoveToFront(el)
	} else {
		if len(s.entries) >= s.maxEntries {
			s.evictLRULocked()
		}
		e = &entry{key: key, limiter: rate.NewLimiter(s.rps, s.burst)}
		s.entries[key] = s.lru.PushFront(e)
	}
	e.lastSeen = now
	s.mu.Unlock()
	return e.limiter.AllowN(now, 1)
}

// evictLRULocked drops the least-recently-seen key in O(1). Caller holds s.mu.
func (s *Store) evictLRULocked() {
	if el := s.lru.Back(); el != nil {
		s.lru.Remove(el)
		delete(s.entries, el.Value.(*entry).key)
	}
}

// Len reports the number of tracked keys.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
