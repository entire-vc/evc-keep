package oidc

import (
	"crypto/sha256"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	// pendingTTL is how long a started login may take to come back from the
	// provider.
	pendingTTL = 10 * time.Minute
	// maxPending bounds the memory unauthenticated visitors can make the
	// server hold; maxPendingPerOrg keeps one organization's flood from
	// closing the login of every other.
	maxPending       = 10000
	maxPendingPerOrg = 1000
	// sweepGap bounds how often a full store is scanned for expired logins.
	sweepGap = time.Second
)

// pending is a started login: everything the callback must match, kept on
// the server. The browser holds only the binding handle (a cookie), and the
// store is keyed by its SHA-256, so a dump of the map cannot complete a login.
type pending struct {
	org      uuid.UUID
	provider Provider
	redirect string
	state    string
	nonce    string
	verifier string
	expires  time.Time
}

type pendingStore struct {
	mu        sync.Mutex
	m         map[[32]byte]pending
	perOrg    map[uuid.UUID]int
	lastSweep time.Time
}

func (s *pendingStore) full(org uuid.UUID) bool {
	return len(s.m) >= maxPending || s.perOrg[org] >= maxPendingPerOrg
}

func (s *pendingStore) put(binding string, p pending, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full(p.org) && now.Sub(s.lastSweep) >= sweepGap {
		s.lastSweep = now
		for k, v := range s.m {
			if !now.Before(v.expires) {
				s.remove(k, v)
			}
		}
	}
	if s.full(p.org) {
		return ErrBusy
	}
	s.m[sha256.Sum256([]byte(binding))] = p
	s.perOrg[p.org]++
	return nil
}

func (s *pendingStore) remove(k [32]byte, p pending) {
	delete(s.m, k)
	if s.perOrg[p.org]--; s.perOrg[p.org] <= 0 {
		delete(s.perOrg, p.org)
	}
}

// take removes the login and returns it. It is one-time whatever happens
// next: a wrong state, a failed exchange or a bad token all burn it, so a
// state is never accepted twice.
func (s *pendingStore) take(binding string, now time.Time) (pending, bool) {
	key := sha256.Sum256([]byte(binding))
	s.mu.Lock()
	p, ok := s.m[key]
	if ok {
		s.remove(key, p)
	}
	s.mu.Unlock()
	if !ok || !now.Before(p.expires) {
		return pending{}, false
	}
	return p, true
}
