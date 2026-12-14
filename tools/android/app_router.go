package sing_tun

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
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
	owner    func(net.Addr, net.Addr) (int, bool)
	dial     func(context.Context, uint64, string, string, uint16) (net.Conn, error)
	public6  bool
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	state    atomic.Pointer[appState]
	flows    map[udpTuple]*appFlow
	queues   [4]chan appPacket
	failures atomic.Uint64
}

type appState struct {
	enabled bool
	handle  uint64
}

type udpTuple struct{ src, dst netip.AddrPort }
type appFlow struct {
	uid     int
	target  string
	cancel  context.CancelFunc
	pending chan []byte
	writer  network.PacketWriter
}
type appPacket struct {
	meta   M.Metadata
	data   *buf.Buffer
	init   func(network.PacketConn) network.PacketWriter
	normal func()
}

func NewAppRouter(enabled, public6 bool, owner func(net.Addr, net.Addr) (int, bool),
	dial func(context.Context, uint64, string, string, uint16) (net.Conn, error)) *AppRouter {
	r := &AppRouter{owner: owner, dial: dial, public6: public6, flows: make(map[udpTuple]*appFlow)}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.state.Store(&appState{enabled: enabled})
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
	if n := r.failures.Add(1); n == 1 || n%256 == 0 {
		log.Warnln("Android app forwarding: %s (total=%d)", reason, n)
	}
}

func (r *AppRouter) resetLocked(s *appState) {
	r.state.Store(s)
	for k, flow := range r.flows {
		delete(r.flows, k)
		flow.cancel()
	}
}

func (r *AppRouter) SetNetwork(handle uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.state.Load(); old.handle != handle {
		r.resetLocked(&appState{enabled: old.enabled, handle: handle})
	}
}

func (r *AppRouter) SetAccess(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetLocked(&appState{enabled: enabled, handle: r.state.Load().handle})
}

func (r *AppRouter) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	r.cancel()
	r.resetLocked(&appState{})
	for _, q := range r.queues {
		close(q)
	}
}

// Never infer a hostname from a real CDN IP. Only synthetic destinations
// need reverse mapping. Never dial an unmapped synthetic IP on the wire.
func physicalTarget(ip netip.Addr) (string, error) {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return "", errors.New("invalid direct destination")
	}
	if !resolver.IsFakeIP(ip) {
		return ip.String(), nil
	}
	host, ok := resolver.FindHostByIP(ip)
	if !ok || host == "" || strings.ContainsRune(host, 0) {
		return "", errors.New("missing synthetic address mapping")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errors.New("invalid synthetic hostname")
	}
	return host, nil
}

func (r *AppRouter) blocked(ip netip.Addr) bool { return ip.Unmap().Is6() && !r.public6 }

func (r *AppRouter) tcp(conn net.Conn, m M.Metadata) (bool, error) {
	s := r.state.Load()
	if s.enabled {
		uid, direct := r.owner(m.Source.Unwrap().TCPAddr(), m.Destination.Unwrap().TCPAddr())
		if direct && uid >= 0 {
			host, err := physicalTarget(m.Destination.Addr.Unmap())
			if err != nil {
				r.report("invalid TCP mapping")
				return true, err
			}
			ctx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
			defer cancel()
			out, err := r.dial(ctx, s.handle, "tcp", host, m.Destination.Port)
			if err != nil {
				r.report("direct TCP dial failed")
				return true, err
			}
			if r.state.Load() != s || r.ctx.Err() != nil {
				out.Close()
				return true, net.ErrClosed
			}
			stop := context.AfterFunc(r.ctx, func() { out.Close(); conn.Close() })
			defer stop()
			N.Relay(conn, out)
			return true, nil
		}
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
		uid, direct = r.owner(m.Source.Unwrap().UDPAddr(), m.Destination.Unwrap().UDPAddr())
	}
	if s != r.state.Load() {
		p.data.Release()
		return
	}
	r.mu.Lock()
	flow := r.flows[k]
	if flow != nil && (!direct || flow.uid != uid) {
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
		r.report("invalid UDP mapping")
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
		ctx, cancel := context.WithCancel(r.ctx)
		flow = &appFlow{uid: uid, target: host, cancel: cancel, pending: make(chan []byte, 32), writer: p.init(nil)}
		r.flows[k] = flow
		r.mu.Unlock()
		go r.runUDP(ctx, k, flow, s.handle)
	}
	select {
	case flow.pending <- bytes.Clone(p.data.Bytes()):
	default:
		r.report("UDP flow queue full")
	}
}

// One slow physical lookup must not block unrelated sockets on the same worker.
func (r *AppRouter) runUDP(ctx context.Context, k udpTuple, flow *appFlow, handle uint64) {
	defer r.remove(k, flow)
	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	conn, err := r.dial(lookup, handle, "udp", flow.target, k.dst.Port())
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			r.report("direct UDP dial failed")
		}
		return
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(time.Minute))
	go r.read(k, flow, conn)
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-flow.pending:
			if ctx.Err() != nil {
				return
			}
			conn.SetReadDeadline(time.Now().Add(time.Minute))
			conn.SetWriteDeadline(time.Now().Add(time.Second))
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

func (r *AppRouter) read(k udpTuple, flow *appFlow, conn net.Conn) {
	defer r.remove(k, flow)
	for {
		b := buf.NewSize(65535)
		n, err := conn.Read(b.FreeBytes())
		if err != nil {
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
		b.Truncate(n)
		// Restore the app-visible source, including the original fake IP.
		if err = flow.writer.WritePacket(b, M.SocksaddrFromNetIP(k.dst)); err != nil {
			r.report("UDP reply failed")
			return
		}
	}
}
