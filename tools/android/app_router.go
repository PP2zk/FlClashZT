package sing_tun

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
)

// AppRouter belongs to one Android TUN. ZeroTier has already claimed its
// routes. Only confirmed exclusions can use the independent physical dialer.
type AppRouter struct {
	owner    func(net.Addr, net.Addr) Ownership
	dial     func(context.Context, *DirectDNS, uint64, string, string, uint16) (net.Conn, error)
	public6  bool
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	state    atomic.Pointer[appState]
	flows    map[udpTuple]*appFlow
	queues   [4]chan appPacket
	failures atomic.Uint64
	health   directHealth
	losing   bool
}

type appState struct {
	generation uint64
	ctx        context.Context
	cancel     context.CancelFunc
	addresses  string
	selected   time.Time
	dns        DirectDNS
	enabled    bool
	handle     uint64
}

type udpTuple struct{ src, dst netip.AddrPort }
type appFlow struct {
	uid         int
	target      string
	cancel      context.CancelFunc
	pending     chan []byte
	writer      network.PacketWriter
	outstanding atomic.Bool
}
type appPacket struct {
	meta   M.Metadata
	data   *buf.Buffer
	init   func(network.PacketConn) network.PacketWriter
	normal func()
}

func NewAppRouter(enabled, public6 bool, owner func(net.Addr, net.Addr) Ownership,
	dial func(context.Context, *DirectDNS, uint64, string, string, uint16) (net.Conn, error)) *AppRouter {
	r := &AppRouter{owner: owner, dial: dial, public6: public6, flows: make(map[udpTuple]*appFlow)}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.resetLocked(&appState{enabled: enabled})
	for i := range r.queues {
		q := make(chan appPacket, 128)
		r.queues[i] = q
		go func() {
			for p := range q {
				r.send(p)
			}
		}()
	}
	return r
}

func (r *AppRouter) report(reason string) {
	r.health.failure(reason)
	r.logFailure(reason)
}
func (r *AppRouter) logFailure(reason string) {
	if n := r.failures.Add(1); n == 1 || n%256 == 0 {
		log.Warnln("Android app forwarding: %s (total=%d)", reason, n)
	}
}

func (r *AppRouter) resetLocked(s *appState) {
	s.ctx, s.cancel = context.WithCancel(r.ctx)
	s.dns.health = &r.health
	if old := r.state.Swap(s); old != nil {
		old.cancel()
	}
	for k, flow := range r.flows {
		delete(r.flows, k)
		flow.cancel()
	}
}

func (r *AppRouter) SetNetwork(handle uint64, addresses string, losing bool) {
	r.SetUnderlay(handle, addresses, losing, true)
}

func (r *AppRouter) SetUnderlay(handle uint64, addresses string, losing, internetV6 bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.state.Load()
	changed := old.handle != handle || old.addresses != addresses
	if losing && (!r.losing || changed) {
		r.health.event("network grace")
	} else if !losing && r.losing && !changed {
		r.health.event("grace ended")
	}
	r.losing = losing
	if changed {
		if handle == 0 {
			r.health.event("no network")
		} else if old.handle == handle {
			r.health.event("addresses changed")
		} else {
			r.health.event("network selected")
		}
		next := &appState{enabled: old.enabled, handle: handle, addresses: addresses, generation: old.generation + 1, selected: time.Now()}
		next.dns.PreferIPv4.Store(!internetV6)
		r.resetLocked(next)
	} else if old.dns.PreferIPv4.Swap(!internetV6) != !internetV6 {
		r.health.event("IPv6 capability changed")
	}
}

func (r *AppRouter) SetAccess(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.state.Load()
	next := &appState{enabled: enabled, handle: old.handle, addresses: old.addresses, generation: old.generation, selected: old.selected}
	next.dns.PreferIPv4.Store(old.dns.PreferIPv4.Load())
	r.resetLocked(next)
}

func (r *AppRouter) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	r.cancel()
	r.health.close()
	r.resetLocked(&appState{})
	for _, q := range r.queues {
		close(q)
	}
}

var (
	badDirect     = errors.New("invalid direct destination")
	missingFake   = errors.New("missing synthetic address mapping")
	malformedFake = errors.New("malformed synthetic hostname")
	literalFake   = errors.New("synthetic hostname is an IP")
)

// Never infer a hostname from a real CDN IP. Only synthetic destinations
// need reverse mapping. Never dial an unmapped synthetic IP on the wire.
func physicalTarget(ip netip.Addr) (string, error) {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return "", badDirect
	}
	if !resolver.IsFakeIP(ip) {
		return ip.String(), nil
	}
	host, ok := resolver.FindHostByIP(ip)
	if !ok {
		return "", missingFake
	}
	if host == "" || strings.ContainsRune(host, 0) {
		return "", malformedFake
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", literalFake
	}
	return host, nil
}

func (r *AppRouter) blocked(ip netip.Addr) bool { return ip.Unmap().Is6() && !r.public6 }

type Ownership struct {
	UID                int
	HasPackage, Direct bool
}

// Android already retries a negative UID after 4 ms. Retry the whole
// classification once, preserving the UID if only the package was missing.
func (r *AppRouter) classify(s *appState, protocol string, src, dst net.Addr) (int, bool) {
	first := r.owner(src, dst)
	if first.UID >= 0 && first.HasPackage {
		return first.UID, first.Direct
	}
	kind := " UID unknown"
	if first.UID >= 0 {
		kind = " package unknown"
	}
	select {
	case <-s.ctx.Done():
		return -1, false
	case <-time.After(8 * time.Millisecond):
	}
	next := r.owner(src, dst)
	if next.UID >= 0 && next.HasPackage {
		if first.UID >= 0 && first.UID != next.UID {
			r.health.event(protocol + " owner changed during lookup")
			return -1, false
		}
		r.health.event(protocol + kind + " recovered")
		return next.UID, next.Direct
	}
	if next.UID >= 0 {
		kind = " package unknown"
	}
	r.health.event(protocol + kind)
	return -1, false
}

func (r *AppRouter) tcp(conn net.Conn, m M.Metadata) (bool, error) {
	s := r.state.Load()
	deadline := time.Now().Add(10 * time.Second)
	initialUID := -1
	var initialHost string
	for attempt := 0; s.enabled && attempt < 2; attempt++ {
		uid, direct := r.classify(s, "TCP", m.Source.Unwrap().TCPAddr(), m.Destination.Unwrap().TCPAddr())
		if attempt > 0 && (uid != initialUID || !direct) {
			return true, net.ErrClosed
		}
		if !direct || uid < 0 {
			if s != r.state.Load() || r.ctx.Err() != nil {
				return true, net.ErrClosed
			}
			break
		}
		initialUID = uid
		host, err := physicalTarget(m.Destination.Addr.Unmap())
		if err != nil {
			r.health.mapping("TCP", err, uid, m.Destination.Addr.Unmap())
			return true, err
		}
		if attempt > 0 && host != initialHost {
			return true, net.ErrClosed
		}
		initialHost = host
		ctx, cancel := context.WithDeadline(s.ctx, deadline)
		started := time.Now()
		out, err := r.dial(ctx, &s.dns, s.handle, "tcp", host, m.Destination.Port)
		cancel()
		if next := r.state.Load(); next != s || r.ctx.Err() != nil {
			if out != nil {
				out.Close()
			}
			// Only retry before forwarding any bytes. Never replay a live stream.
			if attempt == 0 && r.ctx.Err() == nil && next.enabled && next.handle != 0 &&
				next.generation != s.generation && time.Now().Before(deadline) {
				s = next
				r.health.event("TCP handover retry")
				continue
			}
			return true, net.ErrClosed
		}
		if err != nil {
			r.recordDial("TCP", err, s, started, host, uid)
			if attempt == 0 && s.retryable(err, host) && time.Until(deadline) > 150*time.Millisecond {
				select {
				case <-s.ctx.Done():
				case <-time.After(150 * time.Millisecond):
				}
				next := r.state.Load()
				if next.enabled && next.handle != 0 && r.ctx.Err() == nil && (next == s || next.generation != s.generation) {
					s = next
					r.health.event("TCP handover retry")
					continue
				}
			}
			return true, err
		}
		r.health.directSuccess("TCP", uid)
		stop := context.AfterFunc(s.ctx, func() { out.Close(); conn.Close() })
		defer stop()
		N.Relay(conn, out)
		return true, nil
	}
	if r.blocked(m.Destination.Addr) {
		return true, errors.New("public IPv6 disabled")
	}
	return false, nil
}

// Keep Android binder calls off gVisor's receive loop. Each source port
// stays on one worker. A reused UDP tuple is not proof of the sender's UID.
func (r *AppRouter) enqueue(p appPacket) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		p.data.Release()
		return
	}
	select {
	case r.queues[int(p.meta.Source.Port)%len(r.queues)] <- p:
	default:
		p.data.Release()
		r.report("UDP classification queue full")
	}
}

func (r *AppRouter) send(p appPacket) {
	if r.ctx.Err() != nil {
		p.data.Release()
		return
	}
	s := r.state.Load()
	m := p.meta
	k := udpTuple{m.Source.AddrPort(), m.Destination.AddrPort()}
	uid, direct := -1, false
	if s.enabled {
		uid, direct = r.classify(s, "UDP", m.Source.Unwrap().UDPAddr(), m.Destination.Unwrap().UDPAddr())
	}
	r.mu.Lock()
	// A policy/link reset can run while Android is resolving this tuple.
	// Check under the same lock that owns the flow map.
	if s != r.state.Load() || r.ctx.Err() != nil {
		r.mu.Unlock()
		p.data.Release()
		return
	}
	flow := r.flows[k]
	if flow != nil && (!direct || flow.uid != uid) {
		if uid < 0 {
			r.health.event("UDP unverified flow cancelled")
		} else {
			r.health.event("UDP owner or policy changed")
		}
		delete(r.flows, k)
		flow.cancel()
		flow = nil
	}
	r.mu.Unlock()
	if !direct || uid < 0 {
		if r.blocked(k.dst.Addr()) {
			p.data.Release()
			return
		}
		p.normal()
		return
	}
	defer p.data.Release()
	host, err := physicalTarget(k.dst.Addr().Unmap())
	if err != nil {
		r.health.mapping("UDP", err, uid, k.dst.Addr().Unmap())
		return
	}
	if flow != nil && flow.target != host {
		r.remove(k, flow)
		flow = nil
	}
	if flow == nil {
		r.mu.Lock()
		if r.state.Load() != s || len(r.flows) >= 1024 || r.ctx.Err() != nil {
			r.mu.Unlock()
			r.report("UDP session changed or full")
			return
		}
		ctx, cancel := context.WithCancel(s.ctx)
		flow = &appFlow{uid: uid, target: host, cancel: cancel, pending: make(chan []byte, 32), writer: p.init(nil)}
		r.flows[k] = flow
		r.mu.Unlock()
		go r.runUDP(ctx, k, flow, s)
	}
	select {
	case flow.pending <- bytes.Clone(p.data.Bytes()):
	default:
		r.report("UDP flow queue full")
	}
}

// One slow physical lookup must not block unrelated sockets on the same worker.
func (r *AppRouter) runUDP(ctx context.Context, k udpTuple, flow *appFlow, s *appState) {
	defer r.remove(k, flow)
	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	started := time.Now()
	conn, err := r.dial(lookup, &s.dns, s.handle, "udp", flow.target, k.dst.Port())
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			r.recordDial("UDP", err, s, started, flow.target, flow.uid)
		}
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Minute))
	go r.read(ctx, k, flow, conn)
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-flow.pending:
			if ctx.Err() != nil {
				return
			}
			// Only a received datagram renews the read deadline.
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			flow.outstanding.Store(true)
			if _, err := conn.Write(data); err != nil {
				r.report("direct UDP write failed")
				return
			}
		}
	}
}

func (r *AppRouter) remove(k udpTuple, flow *appFlow) {
	r.mu.Lock()
	if r.flows[k] == flow {
		delete(r.flows, k)
	}
	r.mu.Unlock()
	flow.cancel()
}

func (r *AppRouter) read(ctx context.Context, k udpTuple, flow *appFlow, conn net.Conn) {
	defer r.remove(k, flow)
	for {
		b := buf.NewSize(65535)
		n, err := conn.Read(b.FreeBytes())
		if err != nil {
			if ctx.Err() == nil && errors.Is(err, os.ErrDeadlineExceeded) && flow.outstanding.Load() {
				r.health.failure("UDP reply timeout")
			}
			b.Release()
			return
		}
		r.mu.Lock()
		active := r.flows[k] == flow
		r.mu.Unlock()
		if !active {
			b.Release()
			return
		}
		conn.SetReadDeadline(time.Now().Add(time.Minute))
		flow.outstanding.Store(false)
		r.health.directSuccess("UDP", flow.uid)
		b.Truncate(n)
		// Restore the app-visible source, including the original fake IP.
		if err = flow.writer.WritePacket(b, M.SocksaddrFromNetIP(k.dst)); err != nil {
			r.report("UDP reply failed")
			return
		}
	}
}
