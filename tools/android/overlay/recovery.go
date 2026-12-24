package ztbridge

import (
	"net"
	"net/netip"
	"slices"
	"time"
)

type datagram struct {
	body []byte
	peer netip.AddrPort
}

// The failure channel belongs to one generation. Closing it is unnecessary:
// retirement closes the sockets and discards the entire channel.
func readSocket(socket *net.UDPConn, toWire chan<- datagram, failed chan<- error) {
	buf := make([]byte, 65535)
	for {
		length, peer, err := socket.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case failed <- err:
			default:
			}
			return
		}
		if length == 0 {
			continue
		}
		select {
		case toWire <- datagram{slices.Clone(buf[:length]), peer}:
		default:
		}
	}
}

type underlay struct {
	device     string
	internetV6 bool
	handle     uint64
	addresses  []netip.Prefix
}

// Ignore rotations of temporary addresses while a usable address in the
// same family survives. Newly available families already have wildcard sockets.
func lostAddresses(old, next []netip.Prefix) bool {
	for _, v4 := range []bool{true, false} {
		had, kept := false, false
		for _, p := range old {
			if p.Addr().Is4() == v4 {
				had = true
				if slices.Contains(next, p) {
					kept = true
					break
				}
			}
		}
		if had && !kept {
			return true
		}
	}
	return false
}

type recoveryBackoff struct {
	until time.Time
	delay time.Duration
}

func (b *recoveryBackoff) failed(now time.Time) {
	if now.Sub(b.until) > time.Minute {
		b.delay = 0
	}
	b.delay = min(max(2*b.delay, time.Second), 30*time.Second)
	b.until = now.Add(b.delay)
}

type destination struct {
	network uint64
	hop     netip.Addr
}

const demandLifetime = 18 * time.Second

type demand struct {
	start, last, probe time.Time
	attempts           int
	trace              uint32
	checked, probed    bool
}

type observation struct {
	at    time.Time
	path  inspection
	trace uint32
}

type pathWatch struct {
	observations map[destination]observation
	pending      map[destination]demand
	next         time.Time
	journal      *pathJournal
}

func (w *pathWatch) sent(now time.Time, d destination) {
	if w.pending == nil {
		w.pending = make(map[destination]demand)
	}
	p, ok := w.pending[d]
	if !ok && len(w.pending) >= 128 {
		return
	}
	if !ok || now.Sub(p.last) > demandLifetime {
		p = demand{start: now}
	}
	p.last = now
	p.attempts++
	w.pending[d] = p
}

// Bit assignments shared with zt_check_peer. A reply is authenticated
// traffic from the target, not necessarily a response to the user's packet.
type inspection int

const (
	targetHeard inspection = 1 << iota
	anyHeard
	mappedPeer
	pathProbed
	pathRetired
	viaRelay
	viaDirect
	inspectFailed
	missingNeighbor
	invalidNeighbor
)

// Keep a single trace across discovery and subsequent IP traffic. An
// authenticated control packet or a neighbor reply alone is not IP recovery.
func (w *pathWatch) trace(d destination, p *demand) {
	if p.trace != 0 || w.journal == nil {
		return
	}
	p.trace = w.observations[d].trace
	if p.trace == 0 {
		p.trace = w.journal.nextID()
	}
}

func (w *pathWatch) hint(d destination, event string, r hintRetry) {
	p, ok := w.pending[d]
	if !ok || w.journal == nil {
		return
	}
	w.trace(d, &p)
	w.pending[d] = p
	w.journal.hint(event, p.trace, r)
}

func (w *pathWatch) confirmed(d destination, now time.Time) {
	p, ok := w.pending[d]
	if !ok {
		return
	}
	w.trace(d, &p)
	// Start the path timer at the first actual unicast IP send.
	w.pending[d] = demand{start: now, last: now, attempts: 1, trace: p.trace}
	w.journal.add("neighbor_confirmed", p.trace, 0)
}

func (w *pathWatch) received(now time.Time, d destination, read func() inspection) {
	p := w.pending[d]
	delete(w.pending, d)
	if w.journal == nil {
		return
	}
	last, seen := w.observations[d]
	if p.trace == 0 && seen && now.Sub(last.at) < time.Second {
		return
	}
	path := read()
	if !seen && len(w.observations) >= 128 {
		if p.trace != 0 {
			w.journal.add("target_traffic", p.trace, path)
		}
		return
	}
	if w.observations == nil {
		w.observations = make(map[destination]observation)
	}
	if last.trace == 0 {
		last.trace = p.trace
		if last.trace == 0 {
			last.trace = w.journal.nextID()
		}
	}
	if p.trace != 0 {
		w.journal.add("target_traffic", p.trace, path)
	} else if path != 0 && path != last.path {
		w.journal.add("path_observed", last.trace, path)
	}
	w.observations[d] = observation{now, path, last.trace}
}

// One inspection per second across networks. Oldest due first so a busy
// destination cannot indefinitely postpone another destination's probe.
func (w *pathWatch) check(now time.Time, inspect func(destination, time.Time, bool) inspection) bool {
	if len(w.pending) == 0 || now.Before(w.next) {
		return false
	}
	var d destination
	var due time.Time
	for k, p := range w.pending {
		if now.Sub(p.last) > demandLifetime {
			if p.trace != 0 {
				w.journal.add("demand_expired", p.trace, 0)
			}
			delete(w.pending, k)
			continue
		}
		if p.attempts < 2 || !p.last.After(p.probe) {
			continue
		}
		at := p.start.Add(2 * time.Second)
		if !p.probe.IsZero() {
			at = p.probe.Add(4 * time.Second)
			if p.checked {
				at = p.probe.Add(15 * time.Second)
			}
		}
		if !now.Before(at) && (due.IsZero() || at.Before(due)) {
			d, due = k, at
		}
	}
	if due.IsZero() {
		return false
	}
	w.next = now.Add(time.Second)
	p := w.pending[d]
	stale := !p.probe.IsZero()
	since := p.probe
	if !stale {
		since = p.start
	}
	w.trace(d, &p)
	w.pending[d] = p
	result := inspect(d, since, stale && p.probed)
	action := "sdk_peer_missing"
	switch {
	case result&inspectFailed != 0:
		action = "inspection_failed"
	case result&missingNeighbor != 0:
		action = "neighbor_missing"
	case result&invalidNeighbor != 0:
		action = "neighbor_noncanonical"
	case result&targetHeard != 0:
		action = "target_heard"
	case result&pathRetired != 0:
		action = "path_retired"
	case result&pathProbed != 0:
		action = "path_probed"
	case result&mappedPeer != 0:
		action = "no_direct_path"
	}
	w.journal.add(action, p.trace, result)
	// A lookup or an SDK control receipt did not probe a path. Give the
	// first real probe its short recheck even after a delayed SDK lookup.
	probed := result&pathProbed != 0
	p.checked = stale && (!probed || p.probed)
	p.probe, p.probed = now, probed
	w.pending[d] = p
	// Only the expensive whole-node fallback depends on unrelated peers.
	return stale && result&(targetHeard|anyHeard|inspectFailed) == 0 && now.Sub(p.start) >= 30*time.Second && now.Sub(p.last) <= 5*time.Second
}

const neighborLifetime = 3 * time.Second

type pending struct {
	packet               []byte
	local                netip.Addr
	requested, lastProbe time.Time
}

type neighborQueue map[netip.Addr]pending

// Keep the first packet for one second. A retransmission can replace it,
// but shares the same probe budget as timer-driven ARP and NDP.
func (q neighborQueue) enqueue(now time.Time, hop, local netip.Addr, packet []byte) bool {
	old, exists := q[hop]
	if exists && now.Sub(old.requested) < time.Second {
		return false
	}
	if !exists && len(q) >= 128 {
		for key, p := range q {
			if now.Sub(p.requested) >= neighborLifetime {
				delete(q, key)
			}
		}
		if len(q) >= 128 {
			return false
		}
	}
	send := !exists || old.local != local || now.Sub(old.lastProbe) >= time.Second
	if send {
		old.lastProbe = now
	}
	q[hop] = pending{packet, local, now, old.lastProbe}
	return send
}

// A retry must never extend the queued packet's lifetime or count as app demand.
func (q neighborQueue) retry(now time.Time, resolve func(local, hop netip.Addr)) {
	for hop, p := range q {
		if now.Sub(p.requested) >= neighborLifetime {
			delete(q, hop)
		} else if now.Sub(p.lastProbe) >= time.Second {
			p.lastProbe = now
			q[hop] = p
			resolve(p.local, hop)
		}
	}
}

// SDK deadlines are Unix milliseconds. Recovery and maintenance use elapsed
// time. A failed generation has no SDK to poll and sleeps until its retry.
func nextNodeWake(now time.Time, deadline int64, live bool, retry, snapshot, recheck time.Time, waiting bool) time.Duration {
	if !live {
		return max(0, retry.Sub(now))
	}
	// Re-read the wall clock after a clock jump. A missing or stale SDK
	// deadline must never cause a tight retry loop.
	delay := time.Duration(min(int64(5000), deadline-now.UnixMilli())) * time.Millisecond
	if delay <= 0 {
		delay = 100 * time.Millisecond
	}
	for _, due := range [...]time.Time{retry, snapshot, recheck} {
		if !due.IsZero() {
			delay = min(delay, max(0, due.Sub(now)))
		}
	}
	// Keep the original resolution while actively resolving neighbors.
	if waiting {
		delay = min(delay, 100*time.Millisecond)
	}
	return delay
}
