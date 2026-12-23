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
	handle    uint64
	addresses []netip.Prefix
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

type demand struct {
	start, last, probe time.Time
	attempts           int
}

type pathWatch struct {
	pending map[destination]demand
	next    time.Time
}

func (w *pathWatch) sent(now time.Time, d destination) {
	if w.pending == nil {
		w.pending = make(map[destination]demand)
	}
	p, ok := w.pending[d]
	if !ok && len(w.pending) >= 128 {
		return
	}
	if !ok || now.Sub(p.last) > 18*time.Second {
		p = demand{start: now}
	}
	p.last = now
	p.attempts++
	w.pending[d] = p
}

// Called by the node's event loop. Limit probes across all networks.
// Repeated demand must continue after the probe before any escalation.
func (w *pathWatch) check(now time.Time, inspect func(destination, time.Time, bool) (bool, bool)) bool {
	if len(w.pending) == 0 || now.Before(w.next) {
		return false
	}
	w.next = now.Add(time.Second)
	for d, p := range w.pending {
		if now.Sub(p.last) > 18*time.Second {
			delete(w.pending, d)
			continue
		}
		if p.attempts < 2 || now.Sub(p.start) < 5*time.Second || !p.last.After(p.probe) {
			continue
		}
		if !p.probe.IsZero() && now.Sub(p.probe) < 15*time.Second {
			continue
		}
		stale := !p.probe.IsZero() && now.Sub(p.start) >= 20*time.Second
		answered, anyAlive := inspect(d, p.probe, stale)
		if answered {
			delete(w.pending, d)
			return false
		}
		p.probe = now
		w.pending[d] = p
		if stale && !anyAlive && now.Sub(p.start) >= 30*time.Second && now.Sub(p.last) <= 5*time.Second {
			return true
		}
		return false
	}
	return false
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
