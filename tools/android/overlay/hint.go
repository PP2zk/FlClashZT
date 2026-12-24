package ztbridge

import (
	"sync/atomic"
	"time"
)

// Flags mirror hint_trace.hpp. Readiness is sampled independently of
// the route actually taken. The first RX can be unrelated peer traffic.
type hintState uint32

const (
	hintIdentity hintState = 1 << iota
	hintUpstream
	hintQueued
	hintSubmitted
	hintFailed
	hintDropped
	hintDirect
	hintRelay
	hintExpired
	hintRxDirect
	hintRxRelay
	hintTracked
	hintWaiting
)

var hintSequence atomic.Uint64

type hintRetry struct {
	token      uint64
	attempts   int
	last, next time.Time
	state      hintState
	advanced   bool
}

// No timer or traffic of its own. Called on ordinary ARP/NS resolution
// attempts and once more on confirmation. Never extend the original TTL.
func (r *hintRetry) observe(now time.Time, state hintState) bool {
	old := r.state
	if state == old {
		return false
	}
	r.state = state
	if state&^old&(hintIdentity|hintUpstream) != 0 {
		r.advanced = true
	}
	if state&hintSubmitted != 0 && old&hintSubmitted == 0 {
		// A queued request just left the SDK. Let it receive a reply.
		r.advanced = false
		r.last = now
	}
	return true
}

func (r *hintRetry) due(now time.Time) bool {
	if r.attempts == 0 {
		return true
	}
	if r.attempts >= 5 || r.state&(hintQueued|hintWaiting) != 0 || now.Sub(r.last) < 2*time.Second {
		return false
	}
	// When tracking was lost (e.g. node replacement), allow the SDK queue
	// timeout plus one resolution interval before considering a retry.
	if r.state&hintTracked == 0 && now.Sub(r.last) < 6*time.Second {
		return false
	}
	return r.advanced || !now.Before(r.next)
}

func (r *hintRetry) start(now time.Time) {
	r.token = hintSequence.Add(1)
	r.last = now
	r.next = now.Add(min(4*time.Second<<r.attempts, 16*time.Second))
	r.attempts++
	r.advanced = false
}

type hintIO struct {
	send func(mac uint64, data []byte, token uint64)
	read func(mac, token uint64) hintState
	note func(string, hintRetry)
}
