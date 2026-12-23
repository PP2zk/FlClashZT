package sing_tun

import (
	"encoding/json"
	"net"
	"sync/atomic"
	"time"
)

// PackageCache replaces the Android one-second package cache. It only
// accepts a freshly resolved UID, never a port or a previous flow owner.
// The handler holds its read lock across Resolve and its write lock across
// Reset, so a late callback cannot publish an old permission after a reset.
type PackageCache struct {
	entries [128]atomic.Pointer[packageEntry]
}

type PackageDecision struct {
	PackageName string
	BypassProxy bool
}

type packageEntry struct {
	uid      int
	until    time.Time
	decision PackageDecision
}

func (c *PackageCache) Reset() {
	for i := range c.entries {
		c.entries[i].Store(nil)
	}
}

func (c *PackageCache) Resolve(uid int, fetch func(int) string) PackageDecision {
	return c.resolveAt(uid, fetch, time.Now())
}

func (c *PackageCache) resolveAt(uid int, fetch func(int) string, now time.Time) PackageDecision {
	if uid < 0 {
		return PackageDecision{}
	}
	slot := &c.entries[uid%len(c.entries)]
	if hit := slot.Load(); hit != nil && hit.uid == uid && now.Before(hit.until) {
		// Monotonic time can pause during suspend. Also bound the wall
		// interval, failing closed on a clock rollback or out-of-order call.
		left := hit.until.Round(0).Sub(now.Round(0))
		if left > 0 && left <= time.Second {
			return hit.decision
		}
	}
	var d PackageDecision
	if json.Unmarshal([]byte(fetch(uid)), &d) != nil || d.PackageName == "" {
		return PackageDecision{}
	}
	slot.Store(&packageEntry{uid, now.Add(time.Second), d})
	return d
}

// A lane exists only while packets are pending. It never caches permission.
// The global cap includes packets currently in Binder or waiting to retry.
type ownerLane struct{ packets []queuedPacket }
type queuedPacket struct {
	packet appPacket
	state  *appState
	queued time.Time
}

func (r *AppRouter) enqueue(p appPacket) {
	k := udpTuple{p.meta.Source.AddrPort(), p.meta.Destination.AddrPort()}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		p.data.Release()
		return
	}
	l := r.lanes[k]
	if r.queued >= 512 || (l != nil && len(l.packets) >= 128) {
		p.data.Release()
		r.report("UDP classification queue full")
		return
	}
	if l == nil {
		l = &ownerLane{}
		r.lanes[k] = l
	}
	l.packets = append(l.packets, queuedPacket{p, r.state.Load(), time.Now()})
	r.queued++
	if len(l.packets) == 1 {
		go r.drain(k, l)
	}
}

func (r *AppRouter) drain(k udpTuple, l *ownerLane) {
	var missedUntil time.Time
	var previous *appState
	for {
		r.mu.Lock()
		q := l.packets[0]
		r.mu.Unlock()
		if q.state.ctx.Err() != nil {
			q.packet.data.Release()
		} else if !q.state.enabled {
			r.dispatch(q.state, k, q.packet, -1, false, nil)
		} else {
			m := q.packet.meta
			info := ownerDetails{}
			// Queued siblings of an exhausted lookup still get a fresh check each,
			// but do not each spend another retry window on an already-gone socket.
			retry := previous != q.state || q.queued.After(missedUntil)
			uid, direct := r.lookupOwner(q.state, "UDP", m.Source.Unwrap().UDPAddr(), m.Destination.Unwrap().UDPAddr(), q.queued, retry, &info)
			previous = q.state
			if uid < 0 && retry {
				missedUntil = time.Now()
			} else if uid >= 0 {
				missedUntil = time.Time{}
			}
			var detail *ownerDetails
			if info.Reason != "" || info.Wait >= 10 {
				detail = &info
			}
			r.dispatch(q.state, k, q.packet, uid, direct, detail)
		}
		r.mu.Lock()
		l.packets[0] = queuedPacket{}
		l.packets = l.packets[1:]
		r.queued--
		if len(l.packets) == 0 {
			delete(r.lanes, k)
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
	}
}

func (r *AppRouter) classify(s *appState, protocol string, src, dst net.Addr) (int, bool) {
	return r.lookupOwner(s, protocol, src, dst, time.Now(), true, &ownerDetails{})
}

func ownerReason(o Ownership) string {
	switch o.UID {
	case -2:
		return "permission"
	case -3:
		return "unavailable"
	case -4:
		return "bridge"
	}
	if o.UID < 0 {
		return "unknown"
	}
	if !o.HasPackage {
		return "package"
	}
	return ""
}

func (r *AppRouter) lookupOwner(s *appState, protocol string, src, dst net.Addr, queued time.Time, retry bool, info *ownerDetails) (int, bool) {
	lookup := func() Ownership {
		if protocol == "UDP" {
			select {
			case r.lookups <- struct{}{}:
				defer func() { <-r.lookups }()
			case <-s.ctx.Done():
				return Ownership{UID: -1}
			}
		}
		if info.Retries == 0 {
			info.Wait = time.Since(queued).Milliseconds()
		}
		if s.ctx.Err() != nil {
			return Ownership{UID: -1}
		}
		return r.owner(src, dst)
	}
	first := lookup()
	info.Reason = ownerReason(first)
	if info.Reason == "" {
		return first.UID, first.Direct
	}
	kind := " UID unknown"
	if first.UID >= 0 {
		kind = " package unknown"
	}
	delays := []time.Duration{8 * time.Millisecond}
	if protocol == "UDP" {
		delays = []time.Duration{4 * time.Millisecond, 16 * time.Millisecond}
	}
	if !retry {
		delays = nil
	}
	observed := first.UID
	for _, delay := range delays {
		select {
		case <-s.ctx.Done():
			return -1, false
		case <-time.After(delay):
		}
		info.Retries++
		next := lookup()
		if next.UID >= 0 && observed >= 0 && next.UID != observed {
			info.Reason = "changed"
			r.health.event(protocol + " owner changed during lookup")
			return -1, false
		}
		if next.UID >= 0 && next.HasPackage {
			info.recovered = true
			if protocol != "UDP" {
				r.health.event(protocol + kind + " recovered")
			}
			return next.UID, next.Direct
		}
		if next.UID >= 0 {
			observed = next.UID
			kind = " package unknown"
		}
		if reason := ownerReason(next); reason != "unknown" {
			info.Reason = reason
		}
	}
	if protocol != "UDP" {
		r.health.event(protocol + kind)
	}
	return -1, false
}
