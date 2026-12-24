package sing_tun

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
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
	recent   map[udpTuple]udpHistory
	lanes    map[udpTuple]*ownerLane
	queued   int
	lookups  chan struct{}
	failures atomic.Uint64
	health   directHealth
	activity vpnActivity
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
	uid     int
	target  string
	cancel  context.CancelFunc
	pending chan []byte
	writer  network.PacketWriter
	// The router mutex serializes admission, response windows and retirement.
	trace                         udpTrace
	deadline, lastSend, lastReply time.Time
	window                        udpWindowState
	reportReply                   bool
	sent, received                int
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
	r.lanes = make(map[udpTuple]*ownerLane)
	r.lookups = make(chan struct{}, 4)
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
	r.recent = nil
	for k, flow := range r.flows {
		r.health.flowEvent("UDP state reset", flow, time.Now())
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
		next.dns.NoInternetV6.Store(!internetV6)
		r.resetLocked(next)
	} else if old.dns.NoInternetV6.Swap(!internetV6) != !internetV6 {
		r.health.event("IPv6 capability changed")
	}
}

func (r *AppRouter) SetAccess(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.state.Load()
	next := &appState{enabled: enabled, handle: old.handle, addresses: old.addresses, generation: old.generation, selected: old.selected}
	next.dns.NoInternetV6.Store(old.dns.NoInternetV6.Load())
	r.resetLocked(next)
}

func (r *AppRouter) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	r.cancel()
	r.resetLocked(&appState{})
	r.health.close()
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

// A native return can race delayed timer delivery after a scheduling gap.
func timelyDial(ctx context.Context, conn net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return conn, err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		if conn != nil {
			conn.Close()
		}
		return nil, context.DeadlineExceeded
	}
	return conn, nil
}

// The stable TUN captures ::/0 even without a physical IPv6 route.
// Managed traffic already went to ZeroTier. With proxy IPv6 disabled,
// only verified direct owners on a usable link can use the remaining IPv6.
func (r *AppRouter) unavailable6(s *appState, ip netip.Addr) bool {
	return r.blocked(ip) && (s.handle == 0 || s.dns.NoInternetV6.Load())
}

func (r *AppRouter) tcp(conn net.Conn, m M.Metadata) (bool, error) {
	s := r.state.Load()
	deadline := time.Now().Add(10 * time.Second)
	initialUID := -1
	var initialHost string
	for attempt := 0; s.enabled && attempt < 2; attempt++ {
		if r.unavailable6(s, m.Destination.Addr) {
			return true, errors.New("no physical IPv6 route")
		}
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
		if !time.Now().Before(deadline) {
			return true, context.DeadlineExceeded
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
		out, err = timelyDial(ctx, out, err)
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

const udpWindow = time.Minute

type udpWindowState uint8

const (
	udpIdle     udpWindowState = iota
	udpReserved                // accepted for writing, protects against an older idle deadline
	udpAwaiting                // only a reply may start the next window
)

// Diagnostic state only. Never consult this for ownership, routing or dialing.
type udpHistory struct {
	trace  udpTrace
	until  time.Time
	normal bool
}

func (r *AppRouter) remember(k udpTuple, trace udpTrace, normal bool, now time.Time) {
	if r.recent == nil {
		r.recent = make(map[udpTuple]udpHistory)
	}
	if _, ok := r.recent[k]; !ok && len(r.recent) >= historyLimit {
		var oldest udpTuple
		var stamp time.Time
		for key, v := range r.recent {
			if stamp.IsZero() || v.until.Before(stamp) {
				oldest, stamp = key, v.until
			}
		}
		delete(r.recent, oldest)
	}
	r.recent[k] = udpHistory{trace, now.Add(udpWindow), normal}
}

func (r *AppRouter) history(k udpTuple, now time.Time) udpHistory {
	h := r.recent[k]
	if !h.until.After(now) {
		return udpHistory{}
	}
	return h
}

func newTrace() udpTrace { return udpTrace{ID: rand.Uint64N(1<<52) + 1} }

func (r *AppRouter) retireLocked(k udpTuple, f *appFlow, reason string, now time.Time) {
	if r.flows[k] != f {
		return
	}
	delete(r.flows, k)
	r.remember(k, f.trace, false, now)
	r.health.flowEvent(reason, f, now)
	f.cancel()
}

// A deadline returned by Read may already be obsolete. Admission and the
// reader must reach the same decision before either can touch the flow.
func (r *AppRouter) expireLocked(k udpTuple, f *appFlow, now time.Time) bool {
	if f.deadline.IsZero() || now.Before(f.deadline) {
		return false
	}
	name := "UDP idle expired"
	if f.window == udpReserved {
		name = "UDP send expired"
	} else if f.window == udpAwaiting {
		name = "UDP reply timeout"
	}
	r.retireLocked(k, f, name, now)
	return true
}

func (r *AppRouter) dispatch(s *appState, k udpTuple, p appPacket, uid int, direct bool, info *ownerDetails) {
	r.mu.Lock()
	if s != r.state.Load() || r.ctx.Err() != nil {
		r.mu.Unlock()
		p.data.Release()
		return
	}
	now := time.Now()
	f := r.flows[k]
	if f != nil && r.expireLocked(k, f, now) {
		f = nil
	}
	if f != nil && info != nil && info.Retries > 0 && uid >= 0 && f.uid != uid {
		info.Reason = "changed"
		uid, direct = -1, false
	}
	bypass := direct && uid >= 0 && !r.unavailable6(s, k.dst.Addr())
	blocked := !bypass && r.blocked(k.dst.Addr())
	h := r.history(k, now)
	trace := h.trace
	if f != nil {
		trace = f.trace
	}
	if info != nil {
		if trace.ID == 0 {
			trace = newTrace()
		}
		info.HadFlow = f != nil
		info.Trace = trace
		switch {
		case bypass:
			info.Route = "direct"
		case blocked:
			info.Route = "blocked"
		default:
			info.Route = "normal"
		}
		r.health.ownerEvent(k, info)
	}
	if f != nil && (!bypass || f.uid != uid) {
		name := "UDP owner or policy changed"
		if uid < 0 {
			name = "UDP unverified flow cancelled"
		}
		r.retireLocked(k, f, name, now)
		f = nil
	}
	if !bypass {
		if trace.ID != 0 && !blocked {
			if info == nil && !h.normal {
				r.health.routeEvent("UDP normal handoff", trace)
			}
			if !h.normal {
				r.remember(k, trace, true, now)
			}
		}
		r.mu.Unlock()
		if blocked {
			p.data.Release()
		} else {
			p.normal()
		}
		return
	}
	r.mu.Unlock()
	defer p.data.Release()
	host, err := physicalTarget(k.dst.Addr().Unmap())
	if err != nil {
		r.health.mapping("UDP", err, uid, k.dst.Addr().Unmap())
		return
	}
	data := bytes.Clone(p.data.Bytes())
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Load() != s || r.ctx.Err() != nil {
		return
	}
	now = time.Now()
	// Re-read after target resolution. Never enqueue through a detached pointer.
	f = r.flows[k]
	if f != nil && r.expireLocked(k, f, now) {
		f = nil
	}
	if f != nil && f.target != host {
		r.retireLocked(k, f, "UDP target changed", now)
		f = nil
	}
	if f == nil {
		if len(r.flows) >= 1024 {
			r.report("UDP session changed or full")
			return
		}
		previous := r.history(k, now).trace
		if previous.ID != 0 {
			trace = previous
		}
		if trace.ID == 0 {
			trace = newTrace()
		}
		trace.Generation++
		delete(r.recent, k)
		ctx, cancel := context.WithCancel(s.ctx)
		f = &appFlow{
			trace: trace, uid: uid, target: host, cancel: cancel,
			pending: make(chan []byte, 32), writer: p.init(nil),
			reportReply: previous.ID != 0 || info != nil,
		}
		r.flows[k] = f
		if previous.ID != 0 {
			r.health.routeEvent("UDP direct reopened", trace)
		} else if info != nil {
			r.health.routeEvent("UDP direct admitted", trace)
		}
		go r.runUDP(ctx, k, f, s)
	}
	select {
	case f.pending <- data:
		// Reserve the first wait before releasing the lock, even if the writer
		// has not run yet. A burst cannot keep a silent socket alive forever.
		if f.window == udpIdle {
			f.window = udpReserved
			f.deadline = now.Add(udpWindow)
		}
	default:
		r.health.flowEvent("UDP flow queue full", f, now)
	}
}

// One slow physical lookup must not block unrelated sockets on the same worker.
func (r *AppRouter) runUDP(ctx context.Context, k udpTuple, flow *appFlow, s *appState) {
	defer r.remove(k, flow, "UDP socket closed")
	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	started := time.Now()
	conn, err := r.dial(lookup, &s.dns, s.handle, "udp", flow.target, k.dst.Port())
	conn, err = timelyDial(lookup, conn, err)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			r.recordDial("UDP", err, s, started, flow.target, flow.uid)
		}
		return
	}
	defer conn.Close()
	go r.read(ctx, k, flow, conn)
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-flow.pending:
			if ctx.Err() != nil {
				return
			}
			if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
				r.remove(k, flow, "direct UDP write failed")
				return
			}
			r.mu.Lock()
			now := time.Now()
			if r.flows[k] != flow || r.expireLocked(k, flow, now) {
				r.mu.Unlock()
				return
			}
			// Only the first write since a reply gets a new response budget.
			if flow.window != udpAwaiting {
				flow.deadline = now.Add(udpWindow)
			}
			flow.window = udpAwaiting
			flow.lastSend = now
			r.mu.Unlock()
			if n, err := conn.Write(data); err != nil || n != len(data) {
				r.remove(k, flow, "direct UDP write failed")
				return
			}
			r.mu.Lock()
			flow.sent++
			r.mu.Unlock()
		}
	}
}

func (r *AppRouter) remove(k udpTuple, flow *appFlow, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retireLocked(k, flow, reason, time.Now())
}

func (r *AppRouter) read(ctx context.Context, k udpTuple, flow *appFlow, conn net.Conn) {
	for {
		r.mu.Lock()
		if r.flows[k] != flow || ctx.Err() != nil {
			r.mu.Unlock()
			return
		}
		deadline := flow.deadline
		r.mu.Unlock()
		if err := conn.SetReadDeadline(deadline); err != nil {
			r.remove(k, flow, "UDP read failed")
			return
		}
		b := buf.NewSize(65535)
		n, err := conn.Read(b.FreeBytes())
		r.mu.Lock()
		if r.flows[k] != flow || ctx.Err() != nil {
			r.mu.Unlock()
			b.Release()
			return
		}
		now := time.Now()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				expired := r.expireLocked(k, flow, now)
				r.mu.Unlock()
				b.Release()
				if expired {
					return
				}
				continue
			}
			r.retireLocked(k, flow, "UDP read failed", now)
			r.mu.Unlock()
			b.Release()
			return
		}
		flow.deadline = now.Add(udpWindow)
		flow.lastReply = now
		flow.window = udpIdle
		flow.received++
		report := flow.reportReply
		flow.reportReply = false
		r.mu.Unlock()
		b.Truncate(n)
		if err = flow.writer.WritePacket(b, M.SocksaddrFromNetIP(k.dst)); err != nil {
			r.remove(k, flow, "UDP reply failed")
			return
		}
		if report {
			r.mu.Lock()
			r.health.flowEvent("UDP reply forwarded", flow, time.Now())
			r.mu.Unlock()
		}
		r.health.directSuccess("UDP", flow.uid)
	}
}
