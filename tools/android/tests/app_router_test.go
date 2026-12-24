package sing_tun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	D "github.com/metacubex/mihomo/dns"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
	wire "github.com/miekg/dns"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type appMapper struct{ resolver.Enhancer }

func (appMapper) IsFakeIP(ip netip.Addr) bool {
	return netip.MustParsePrefix("198.18.0.0/16").Contains(ip)
}
func (appMapper) FindHostByIP(ip netip.Addr) (string, bool) {
	return "img.example", ip == netip.MustParseAddr("198.18.0.5")
}
func useMapper(t *testing.T) {
	old := resolver.DefaultHostMapper
	resolver.DefaultHostMapper = appMapper{}
	t.Cleanup(func() { resolver.DefaultHostMapper = old })
}
func request(dst string) M.Metadata {
	return M.Metadata{Source: M.SocksaddrFromNetIP(netip.MustParseAddrPort("172.19.0.1:45678")), Destination: M.SocksaddrFromNetIP(netip.MustParseAddrPort(dst))}
}

func TestAndroidTCP(t *testing.T) {
	useMapper(t)
	var count atomic.Int32
	r := NewAppRouter(true, false, func(net.Addr, net.Addr) Ownership { return Ownership{123, true, true} }, func(ctx context.Context, dns *DirectDNS, handle uint64, network, host string, port uint16) (net.Conn, error) {
		if network != "tcp" || handle != 123 || port != 443 {
			t.Error("wrong dial")
		}
		i := count.Add(1)
		if host != []string{"192.0.2.9", "img.example", "2001:db8::1"}[i-1] {
			t.Error(host)
		}
		client, echo := net.Pipe()
		go func() { defer echo.Close(); io.Copy(echo, echo) }()
		return client, nil
	})
	defer r.Close()
	r.SetNetwork(123, "", false)
	h := ListenerHandler{apps: r, Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.19.0.1/30")}}
	if !h.systemDNS(netip.MustParseAddrPort("172.19.0.2:53")) || h.systemDNS(netip.MustParseAddrPort("192.0.2.5:53")) {
		t.Fatal("DNS classification")
	}
	for _, dst := range []string{"192.0.2.9:443", "198.18.0.5:443", "[2001:db8::1]:443"} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(5 * time.Second))
		done := make(chan error, 1)
		go func() { done <- h.NewConnection(context.Background(), b, request(dst)) }()
		payload := bytes.Repeat([]byte("sample-image"), 131072)
		go a.Write(payload)
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(a, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatal(dst, err)
		}
		a.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := r.tcp(nil, request("198.18.0.6:443")); !ok || err == nil {
		t.Fatal("missing mapping escaped")
	}
	r.SetAccess(false)
	if ok, _ := r.tcp(nil, request("192.0.2.9:443")); ok {
		t.Fatal("disabled interception")
	}
	if ok, err := r.tcp(nil, request("[2001:db8::1]:443")); !ok || err == nil {
		t.Fatal("IPv6 leak")
	}
	r.SetAccess(true)
	r.owner = func(net.Addr, net.Addr) Ownership { return Ownership{-1, true, true} }
	if ok, _ := r.tcp(nil, request("192.0.2.9:443")); ok {
		t.Fatal("unknown UID bypass")
	}
	if count.Load() != 3 {
		t.Fatal(count.Load())
	}
}

func TestAndroidStableTunIPv6(t *testing.T) {
	useMapper(t)
	m := request("[2001:db8::1]:443")
	k := udpTuple{m.Source.AddrPort(), m.Destination.AddrPort()}
	var calls atomic.Int32
	r := NewAppRouter(true, false, func(net.Addr, net.Addr) Ownership {
		return Ownership{42, true, true}
	}, func(context.Context, *DirectDNS, uint64, string, string, uint16) (net.Conn, error) {
		calls.Add(1)
		return nil, syscall.ECONNREFUSED
	})
	defer r.Close()
	for _, available := range []bool{false, true, false} {
		r.SetUnderlay(1, "same", false, available)
		before := calls.Load()
		ok, err := r.tcp(nil, m)
		if !ok || err == nil || (calls.Load() > before) != available {
			t.Fatal("unexpected TCP handoff", available, err)
		}
		if !available {
			r.dispatch(r.state.Load(), k, appPacket{meta: m, data: buf.As([]byte{1}), normal: func() {
				t.Fatal("IPv6 escaped to proxy")
			}}, 42, true, nil)
			if len(r.flows) != 0 {
				t.Fatal("started direct UDP without physical IPv6")
			}
		}
	}
	proxy := NewAppRouter(false, true, nil, nil)
	defer proxy.Close()
	proxy.SetUnderlay(1, "same", false, false)
	if handled, err := proxy.tcp(nil, m); handled || err != nil {
		t.Fatal("proxy IPv6 must work over IPv4", err)
	}
}

type reply struct {
	addr string
	size int
}
type responder chan reply

func (w responder) WritePacket(b *buf.Buffer, a M.Socksaddr) error {
	defer b.Release()
	w <- reply{a.String(), b.Len()}
	return nil
}
func TestAndroidStableTunDirectUDP6(t *testing.T) {
	useMapper(t)
	r := NewAppRouter(true, false, func(net.Addr, net.Addr) Ownership {
		return Ownership{42, true, true}
	}, func(_ context.Context, _ *DirectDNS, handle uint64, proto, host string, _ uint16) (net.Conn, error) {
		if handle != 2 || proto != "udp" || host != "2001:db8::1" {
			t.Error("unexpected direct destination", handle, proto, host)
		}
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	})
	defer r.Close()
	r.SetUnderlay(1, "", false, false)
	r.SetUnderlay(2, "", false, true)
	h := ListenerHandler{apps: r}
	dst := "[2001:db8::1]:443"
	m := request(dst)
	w := make(responder, 1)
	h.NewPacket(context.Background(), m.Source.AddrPort(), buf.As([]byte{1}), m, func(network.PacketConn) network.PacketWriter { return w })
	select {
	case got := <-w:
		if got != (reply{dst, 1}) {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("IPv6 direct UDP unavailable after handover")
	}
}

func TestAndroidUDP(t *testing.T) {
	useMapper(t)
	var uid atomic.Int32
	uid.Store(123)
	var miss atomic.Int32
	var calls atomic.Int32
	r := NewAppRouter(true, false, func(net.Addr, net.Addr) Ownership {
		if miss.CompareAndSwap(1, 0) {
			return Ownership{UID: -1}
		}
		v := int(uid.Load())
		return Ownership{v, true, v > 0}
	}, func(ctx context.Context, dns *DirectDNS, handle uint64, network, host string, port uint16) (net.Conn, error) {
		if handle == 0 || network != "udp" {
			return nil, errors.New("unexpected network")
		}
		if port == 53 && host != "192.0.2.3" || port == 443 && host != "img.example" {
			t.Error(host)
		}
		calls.Add(1)
		client, echo := net.Pipe()
		go func() { defer echo.Close(); io.Copy(echo, echo) }()
		return client, nil
	})
	defer r.Close()
	r.StartDiagnostics(t.TempDir())
	r.SetNetwork(1, "", false)
	w := make(responder, 4)
	h := ListenerHandler{apps: r, DnsAddrPorts: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:53")}}
	send := func(dst string, size int) {
		m := request(dst)
		h.NewPacket(context.Background(), m.Source.AddrPort(), buf.As(make([]byte, size)), m, func(network.PacketConn) network.PacketWriter { return w })
		select {
		case got := <-w:
			if got != (reply{dst, size}) {
				t.Fatal(got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("UDP timeout", dst)
		}
	}
	for _, size := range []int{1200, 1232, 1280, 1452} {
		send("198.18.0.5:443", size)
	}
	send("192.0.2.3:53", 90)
	if calls.Load() != 2 {
		t.Fatal("destination mixup")
	}
	miss.Store(1)
	send("198.18.0.5:443", 1200)
	if calls.Load() != 2 || miss.Load() != 0 {
		t.Fatal("transient miss replaced confirmed session")
	}
	uid.Store(124)
	send("198.18.0.5:443", 1232)
	r.SetNetwork(2, "", false)
	send("198.18.0.5:443", 1200)
	r.SetAccess(true)
	send("198.18.0.5:443", 1200)
	if calls.Load() != 5 {
		t.Fatal("stale session", calls.Load())
	}
	uid.Store(-1)
	normal := make(chan bool, 1)
	b := buf.As([]byte{1})
	r.enqueue(appPacket{meta: request("198.18.0.5:443"), data: b, normal: func() { b.Release(); normal <- true }})
	select {
	case <-normal:
	case <-time.After(time.Second):
		t.Fatal("unknown UID")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.flows) != 0 {
		t.Fatal("stale UID")
	}
	r.health.mu.Lock()
	defer r.health.mu.Unlock()
	seen := map[string]bool{}
	for _, event := range r.health.events {
		seen[event.Name] = true
	}
	for _, name := range []string{"UDP UID unknown recovered", "UDP owner or policy changed", "UDP UID unknown", "UDP unverified flow cancelled"} {
		if !seen[name] {
			t.Fatal(name, seen)
		}
	}
}

func TestAndroidSlowLookup(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	r := NewAppRouter(true, true, func(net.Addr, net.Addr) Ownership { return Ownership{123, true, true} }, func(ctx context.Context, dns *DirectDNS, handle uint64, network, host string, port uint16) (net.Conn, error) {
		if host == "192.0.2.1" {
			close(started)
			<-ctx.Done()
			close(stopped)
			return nil, ctx.Err()
		}
		client, echo := net.Pipe()
		go func() { defer echo.Close(); io.Copy(echo, echo) }()
		return client, nil
	})
	defer r.Close()
	r.SetNetwork(1, "", false)
	w := make(responder, 1)
	send := func(dst string) {
		r.enqueue(appPacket{meta: request(dst), data: buf.As([]byte{1}), init: func(network.PacketConn) network.PacketWriter { return w }})
	}
	send("192.0.2.1:443")
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("lookup did not start")
	}
	send("192.0.2.2:443")
	select {
	case got := <-w:
		if got.addr != "192.0.2.2:443" {
			t.Fatal(got)
		}
	case <-time.After(time.Second):
		t.Fatal("unrelated packet blocked")
	}
	r.SetNetwork(2, "", false)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stale lookup")
	}
}

func TestAndroidLiveRelay(t *testing.T) {
	useMapper(t)
	r := NewAppRouter(true, true, func(net.Addr, net.Addr) Ownership { return Ownership{1, true, true} },
		func(ctx context.Context, dns *DirectDNS, handle uint64, protocol, host string, port uint16) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		})
	defer r.Close()
	r.SetNetwork(1, "a", false)
	for _, next := range []struct {
		handle uint64
		addr   string
	}{{2, "a"}, {2, "b"}, {0, ""}} {
		app, tun := net.Pipe()
		done := make(chan struct{})
		go func() { r.tcp(tun, request("192.0.2.1:443")); close(done) }()
		app.SetDeadline(time.Now().Add(2 * time.Second))
		echo := func() {
			if _, e := app.Write([]byte{42}); e != nil {
				t.Fatal(e)
			}
			var b [1]byte
			if _, e := io.ReadFull(app, b[:]); e != nil || b[0] != 42 {
				t.Fatal(e, b)
			}
		}
		echo()
		current := r.state.Load()
		r.SetNetwork(current.handle, current.addresses, true)
		echo()
		r.SetNetwork(current.handle, current.addresses, false)
		echo()
		r.SetNetwork(next.handle, next.addr, false)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("old relay still running")
		}
		app.Close()
	}
}

// Exercise the real one-minute deadlines without waiting on wall time.
func TestAndroidUDPWindows(t *testing.T) {
	useMapper(t)
	for _, mode := range []string{"idle", "early", "edge", "silent", "changed", "same", "other", "normal"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var peer net.Conn
				var unknown, normal, dials int
				var ordinary bool
				r := NewAppRouter(true, true, func(net.Addr, net.Addr) Ownership {
					if unknown > 0 {
						unknown--
						return Ownership{UID: -1}
					}
					return Ownership{1, true, !ordinary}
				}, func(context.Context, *DirectDNS, uint64, string, string, uint16) (net.Conn, error) {
					a, b := net.Pipe()
					peer = b
					dials++
					return a, nil
				})
				defer r.Close()
				r.SetNetwork(1, "a", false)
				r.health.dirty = make(chan struct{}, 1)
				got := make(responder, 8)
				dst := "192.0.2.1:443"
				send := func() {
					b := buf.As([]byte{1})
					r.enqueue(appPacket{meta: request(dst), data: b, init: func(network.PacketConn) network.PacketWriter { return got }, normal: func() { normal++; b.Release() }})
					synctest.Wait()
				}
				receive := func() {
					t.Helper()
					var data [1]byte
					if _, e := peer.Read(data[:]); e != nil {
						t.Fatal(e)
					}
					synctest.Wait()
				}
				reply := func() {
					t.Helper()
					if _, err := peer.Write([]byte{2}); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if len(got) != 1 {
						t.Fatal("missing or duplicate reply")
					}
					<-got
				}
				event := func(name string) directEvent {
					t.Helper()
					for _, e := range r.health.events {
						if e.Name == name {
							return e
						}
					}
					t.Fatalf("missing %s: %+v", name, r.health.events)
					return directEvent{}
				}
				send()
				receive()
				reply()
				switch mode {
				case "early", "edge":
					delay := 58 * time.Second
					if mode == "edge" {
						delay = 59990 * time.Millisecond
					}
					time.Sleep(delay)
					send()
					receive()
					time.Sleep(30 * time.Millisecond)
					reply()
					if dials != 1 || len(r.flows) != 1 {
						t.Fatal("lost socket")
					}
					return
				case "changed":
					time.Sleep(59990 * time.Millisecond)
					send()
					receive()
					r.SetNetwork(1, "b", false)
					synctest.Wait()
					if len(r.flows) != 0 || len(r.recent) != 0 {
						t.Fatal("state survived reset")
					}
					event("UDP state reset")
					return
				case "idle":
					time.Sleep(time.Minute)
					synctest.Wait()
					if len(r.flows) != 0 || event("UDP idle expired").UDP.ReplyAge != 60000 {
						t.Fatal("idle not reclaimed")
					}
					return
				}
				time.Sleep(59990 * time.Millisecond)
				send()
				receive()
				if mode == "silent" {
					for i := 0; i < 5; i++ {
						time.Sleep(10 * time.Second)
						send()
						receive()
					}
					time.Sleep(10 * time.Second)
				} else {
					time.Sleep(time.Minute)
				}
				synctest.Wait()
				expired := event("UDP reply timeout").UDP
				if len(r.flows) != 0 || expired.Generation != 1 || expired.ID == 0 || expired.ReplyAge != 119990 {
					t.Fatal("unbounded silence", expired)
				}
				if mode == "silent" {
					if expired.SendAge != 10000 || expired.Sent != 7 || expired.Received != 1 {
						t.Fatal(expired)
					}
				} else {
					if mode == "other" {
						dst = "192.0.2.2:443"
					}
					if mode == "normal" {
						ordinary = true
					} else {
						unknown = 3
					}
					send()
					time.Sleep(25 * time.Millisecond)
					synctest.Wait()
					if normal != 1 {
						t.Fatal("unverified bypass")
					}
					if mode == "normal" {
						if event("UDP normal handoff").UDP.ID != expired.ID {
							t.Fatal("lost trace")
						}
						ordinary = false
					} else {
						o := event("UDP UID unknown").Owner
						if o.HadFlow || o.Route != "normal" || (o.Trace.ID == expired.ID) != (mode == "same") {
							t.Fatal("wrong attribution", o)
						}
					}
					dst = "192.0.2.1:443"
				}
				send()
				receive()
				reply()
				reopened := event("UDP direct reopened").UDP
				forwarded := event("UDP reply forwarded").UDP
				if forwarded.udpTrace != reopened.udpTrace || forwarded.Received != 1 {
					t.Fatal("missing delivery", forwarded)
				}
				if dials != 2 || reopened.ID != expired.ID || reopened.Generation != 2 {
					t.Fatal("redial", reopened)
				}
			})
		})
	}
}

func TestAndroidDirectDNS(t *testing.T) {
	var old, next DirectDNS
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	started := make(chan bool, linkLimit+1)
	lookup := func(uint64, string) DNSAnswer {
		started <- true
		<-release
		return DNSAnswer{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	}
	results := make(chan error, linkLimit)
	for i := 0; i < linkLimit; i++ {
		go func(host string) { _, err := old.Addresses(ctx, 1, host, lookup); results <- err }(fmt.Sprint(i))
	}
	for i := 0; i < linkLimit; i++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("lookup failed to start")
		}
	}
	cancel()
	for i := 0; i < linkLimit; i++ {
		if !errors.Is(<-results, context.Canceled) {
			t.Fatal("caller not cancelled")
		}
	}
	check := func(host string, want error) {
		w, c := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer c()
		if _, err := old.Addresses(w, 1, host, lookup); !errors.Is(err, want) {
			t.Fatal(host, err)
		}
	}
	// The abandoned lookup still occupies a native slot but cannot accept new waiters.
	check("0", errDNSBusy)
	check("extra", errDNSBusy)
	if len(started) != 0 {
		t.Fatal("duplicate native lookup")
	}
	fast := func(uint64, string) DNSAnswer { return DNSAnswer{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}} }
	w, c := context.WithTimeout(context.Background(), time.Second)
	defer c()
	if ips, err := next.Addresses(w, 2, "0", fast); err != nil || ips[0].String() != "192.0.2.2" {
		t.Fatal("handover starved")
	}
	close(release)
	if _, err := old.Addresses(w, 1, "extra", fast); err != nil {
		t.Fatal(err)
	}
	for {
		old.mu.Lock()
		n := len(old.pending) + old.active
		old.mu.Unlock()
		if n == 0 {
			break
		}
		if w.Err() != nil {
			t.Fatal("DNS slots leaked")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAndroidDirectHistory(t *testing.T) {
	dir := t.TempDir()
	r := NewAppRouter(true, true, nil, nil)
	r.StartDiagnostics(dir)
	for i := 0; i < 70; i++ {
		r.SetNetwork(uint64(i%2), "", false)
	}
	r.recordDial("TCP", errors.Join(errDNS, errors.New("private.example")), r.state.Load(), time.Now(), "private.example", 1234)
	r.recordDial("TCP", errDNS, r.state.Load(), time.Now(), "private.example", 1234)
	r.health.directSuccess("TCP", 42)
	r.Close()
	data, err := os.ReadFile(filepath.Join(dir, "embedded-zerotier", "direct-health.json"))
	var events []directEvent
	if err != nil || bytes.Contains(data, []byte("private.example")) || json.Unmarshal(data, &events) != nil || len(events) != 64 || events[62].Count != 2 || events[63].Name != "TCP success" {
		t.Fatal("history", err)
	}
}

func TestAndroidBurstCounts(t *testing.T) {
	dir := t.TempDir()
	r := NewAppRouter(true, true, nil, nil)
	r.StartDiagnostics(dir)
	a := netip.MustParseAddr("198.18.1.2")
	for i := 0; i < 6; i++ {
		r.health.mapping("TCP", missingFake, 123456789+i%2, a)
	}
	r.health.mapping("TCP", literalFake, 123456789, a)
	r.health.mapping("UDP", malformedFake, 123456789, a.Next())
	r.health.mapping("UDP", badDirect, 123456789, a)
	r.Close()
	data, err := os.ReadFile(filepath.Join(dir, "embedded-zerotier", "direct-health.json"))
	var events []directEvent
	if err != nil || bytes.Contains(data, []byte(a.String())) || bytes.Contains(data, []byte("123456789")) || json.Unmarshal(data, &events) != nil || len(events) != 4 {
		t.Fatal("redaction or grouping", err)
	}
	e := events[0]
	if e.Count != 6 || e.Owners != 2 || e.Targets != 1 || e.Name != "TCP fake mapping missing" || e.Pool == nil || events[1].Name != "TCP fake host literal" || events[2].Name != "UDP fake host malformed" || events[3].Name != "UDP invalid destination" {
		t.Fatal("wrong category/counts", events)
	}
}

func TestAndroidFakeToDirect(t *testing.T) {
	old, service := resolver.DefaultHostMapper, resolver.DefaultService
	defer func() { resolver.DefaultHostMapper = old; resolver.DefaultService = service }()
	setup := func() *fakeip.Pool {
		p, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix("198.19.1.0/29"), Managed: true})
		if err != nil {
			t.Fatal(err)
		}
		mapper := D.NewEnhancer(D.EnhancerConfig{EnhancedMode: C.DNSFakeIP, FakeIPPool: p, FakeIPSkipper: &fakeip.Skipper{}})
		resolver.DefaultHostMapper = mapper
		resolver.DefaultService = D.NewService(nil, mapper)
		return p
	}
	query := func(host string) *wire.Msg {
		data, err := new(wire.Msg).SetQuestion(host+".", wire.TypeA).Pack()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := resolver.RelayDnsPacket(context.Background(), data, make([]byte, 1500))
		if err != nil {
			t.Fatal(err)
		}
		msg := new(wire.Msg)
		if err = msg.Unpack(raw); err != nil {
			t.Fatal(err)
		}
		return msg
	}
	p := setup()
	if err := p.FlushFakeIP(); err != nil {
		t.Fatal(err)
	}
	first := query("reader.test")
	if len(first.Answer) != 1 {
		t.Fatal(first.Rcode)
	}
	ip, _ := netip.AddrFromSlice(first.Answer[0].(*wire.A).A)
	ip = ip.Unmap()
	setup()
	for _, name := range []string{"second.test", "third.test"} {
		if len(query(name).Answer) != 1 {
			t.Fatal(name)
		}
	}
	if m := query("overflow.test"); m.Rcode != wire.RcodeServerFailure || len(m.Answer) != 0 {
		t.Fatal("reused live address")
	}
	for i := 0; i < 6; i++ {
		host, err := physicalTarget(ip)
		if host != "reader.test" || err != nil {
			t.Fatal(host, err)
		}
	}
	if err := p.FlushFakeIP(); err != nil {
		t.Fatal(err)
	}
	if _, err := physicalTarget(ip); err != missingFake {
		t.Fatal("missing mapping escaped", err)
	}
}

func TestAndroidHandoverBeforeRelay(t *testing.T) {
	useMapper(t)
	for _, changedUID := range []bool{true, false} {
		uid, calls := 41, 0
		var r *AppRouter
		r = NewAppRouter(true, true, func(net.Addr, net.Addr) Ownership { return Ownership{uid, true, true} },
			func(ctx context.Context, d *DirectDNS, handle uint64, proto, host string, port uint16) (net.Conn, error) {
				calls++
				if calls == 1 {
					old := r.state.Load()
					r.SetUnderlay(2, "new", false, false)
					// Link callbacks may share one clock tick.
					r.state.Load().selected = old.selected
					if changedUID {
						uid++
					}
					return nil, ctx.Err()
				}
				if handle != 2 || !d.NoInternetV6.Load() {
					t.Fatal("wrong link")
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			})
		r.SetUnderlay(1, "old", false, true)
		a, b := net.Pipe()
		b.Close()
		handled, err := r.tcp(a, request("192.0.2.10:443"))
		a.Close()
		r.Close()
		if !handled || changedUID && (err == nil || calls != 1) || !changedUID && (err != nil || calls != 2) {
			t.Fatal(changedUID, calls, err)
		}
	}
}

func TestAndroidLinkOrderAndHealth(t *testing.T) {
	r := NewAppRouter(true, true, nil, nil)
	dir := t.TempDir()
	r.StartDiagnostics(dir)
	r.SetUnderlay(1, "a", false, true)
	before := r.state.Load()
	r.SetUnderlay(1, "a", false, false)
	if before != r.state.Load() || before.ctx.Err() != nil {
		t.Fatal("route preference closed live sessions")
	}
	r.SetAccess(true)
	s := r.state.Load()
	if before.ctx.Err() == nil || !s.dns.NoInternetV6.Load() {
		t.Fatal("route change ignored")
	}
	v6, v4 := netip.MustParseAddr("2001:db8::8"), netip.MustParseAddr("192.0.2.8")
	ips := []netip.Addr{v6, v6.Next(), v4, v4.Next()}
	new(DirectDNS).Order(ips)
	if ips[1] != v4 {
		t.Fatal(ips)
	}
	s.dns.Order(ips)
	if ips[0] != v4 || ips[1] != v4.Next() || ips[2] != v6 {
		t.Fatal(ips)
	}
	s.dns.Order(nil)
	for _, code := range []error{syscall.ENETUNREACH, syscall.ECONNREFUSED} {
		r.recordDial("TCP", &DialError{128, code}, s, time.Now(), "private.example", 123456789)
	}
	r.health.directSuccess("TCP", 1)
	r.health.directSuccess("UDP", 123456789)
	r.health.directSuccess("TCP", 123456789)
	r.recordDial("UDP", context.DeadlineExceeded, s, time.Now(), v4.String(), 1)
	r.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "embedded-zerotier", "direct-health.json"))
	var e []directEvent
	if err != nil || json.Unmarshal(raw, &e) != nil || bytes.Contains(raw, []byte("123456789")) || bytes.Contains(raw, []byte("private.example")) || bytes.Contains(raw, []byte(v4.String())) {
		t.Fatal("invalid history")
	}
	if len(e) != 7 || e[1].Name != "IPv6 capability changed" || e[2].Dial.Code != "network unreachable" || e[2].Dial.Family != 128 || e[3].Dial.Code != "refused" || e[4].Name != "TCP success" || e[5].Name != "TCP same owner success" || e[6].Dial.Source != "literal" || e[6].Dial.Code != "timeout" {
		t.Fatal(string(raw))
	}
}

func TestAndroidPackageRetry(t *testing.T) {
	seq := []Ownership{{42, false, false}, {42, true, true}, {UID: -1}, {UID: -1}, {UID: -1}, {42, false, false}, {43, true, true}}
	r := NewAppRouter(true, true, func(net.Addr, net.Addr) Ownership { u := seq[0]; seq = seq[1:]; return u }, nil)
	defer r.Close()
	r.StartDiagnostics(t.TempDir())
	if u, ok := r.classify(r.state.Load(), "TCP", nil, nil); !ok || u != 42 {
		t.Fatal(u)
	}
	if _, ok := r.classify(r.state.Load(), "UDP", nil, nil); ok || len(seq) != 2 {
		t.Fatal("unknown bypass")
	}
	if _, ok := r.classify(r.state.Load(), "UDP", nil, nil); ok || len(seq) != 0 {
		t.Fatal("changed uid bypass")
	}
	r.health.mu.Lock()
	defer r.health.mu.Unlock()
	if r.health.events[0].Name != "TCP package unknown recovered" || r.health.events[1].Name != "UDP owner changed during lookup" {
		t.Fatal(r.health.events)
	}
}

func TestAndroidTransientRoute(t *testing.T) {
	useMapper(t)
	for _, tc := range []struct {
		reason error
		dst    string
		calls  int
	}{
		{syscall.ENETUNREACH, "192.0.2.1:80", 2},
		{syscall.ECONNREFUSED, "192.0.2.1:80", 1},
		{syscall.ENETUNREACH, "[2001:db8::8]:80", 1},
		{errors.Join(ErrBind, syscall.ENETUNREACH), "192.0.2.1:80", 1},
	} {
		calls, checks := 0, 0
		r := NewAppRouter(true, true, func(net.Addr, net.Addr) Ownership { checks++; return Ownership{1, true, true} },
			func(context.Context, *DirectDNS, uint64, string, string, uint16) (net.Conn, error) {
				calls++
				if calls == 1 {
					return nil, tc.reason
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			})
		r.SetUnderlay(1, "addr", false, false)
		a, b := net.Pipe()
		b.Close()
		handled, err := r.tcp(a, request(tc.dst))
		a.Close()
		r.Close()
		if !handled || checks != tc.calls || calls != tc.calls || (err == nil) != (tc.calls == 2) {
			t.Fatal(tc, calls, checks, err)
		}
	}
}

func awaitDNS(t *testing.T, d *DirectDNS, active, waiters int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.mu.Lock()
		n, w := d.active, 0
		for _, q := range d.pending {
			w += q.waiters
		}
		d.mu.Unlock()
		if n == active && w == waiters {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("active=%d waiters=%d", n, w)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAndroidDNSSharedRecovery(t *testing.T) {
	r := NewAppRouter(true, true, nil, nil)
	dir := t.TempDir()
	r.StartDiagnostics(dir)
	r.SetNetwork(7, "", false)
	d := &r.state.Load().dns
	var calls atomic.Int32
	old, release := make(chan struct{}), make(chan struct{})
	first := netip.MustParseAddr("192.0.2.1")
	second := first.Next()
	lookup := func(_ uint64, _ string) DNSAnswer {
		switch calls.Add(1) {
		case 1:
			<-old
			return DNSAnswer{IPs: []netip.Addr{first}}
		case 2:
			<-release
			return DNSAnswer{IPs: []netip.Addr{second}}
		default:
			return DNSAnswer{}
		}
	}
	ask := func(ctx context.Context) error {
		ips, err := d.addresses(ctx, 7, "hidden.example", lookup, 300*time.Millisecond)
		if err != nil {
			return err
		}
		if len(ips) != 1 || ips[0] != second {
			return errors.New("late result escaped")
		}
		ips[0] = first
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 12)
	go func() { done <- ask(ctx) }()
	for i := 0; i < 9; i++ {
		go func() { done <- ask(context.Background()) }()
	}
	awaitDNS(t, d, 1, 10)
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("caller cancellation")
	}
	awaitDNS(t, d, 2, 9)
	go func() { done <- ask(context.Background()) }()
	awaitDNS(t, d, 2, 10)
	close(old)
	awaitDNS(t, d, 1, 10)
	close(release)
	for i := 0; i < 10; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
	awaitDNS(t, d, 0, 0)
	r.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "embedded-zerotier", "direct-health.json"))
	var events []directEvent
	if err != nil || bytes.Contains(raw, []byte("hidden")) || bytes.Contains(raw, []byte(first.String())) || json.Unmarshal(raw, &events) != nil {
		t.Fatal("unsafe history")
	}
	var expired, late, recovered bool
	for _, e := range events {
		if v := e.DNS; v != nil {
			expired = expired || v.Result == "expired" && v.Attempt == 1 && v.Joins == 9
			late = late || v.Late && v.Attempt == 1 && v.Result == "success"
			recovered = recovered || v.Attempt == 2 && !v.Late && v.Result == "success" && v.Joins == 10
		}
	}
	if !expired || !late || !recovered {
		t.Fatal(string(raw))
	}
}

func TestAndroidDNSBoundedStalls(t *testing.T) {
	var d DirectDNS
	release := make(chan struct{})
	var calls atomic.Int32
	stalled := func(uint64, string) DNSAnswer {
		calls.Add(1)
		<-release
		return DNSAnswer{}
	}
	ctx := context.Background()
	start := time.Now()
	if _, err := d.addresses(ctx, 3, "x", stalled, 60*time.Millisecond); !errors.Is(err, errDNSTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("DNS budget not enforced")
	}
	awaitDNS(t, &d, 2, 0)
	if _, err := d.addresses(ctx, 3, "x", stalled, 40*time.Millisecond); !errors.Is(err, errDNSBusy) || calls.Load() != 2 {
		t.Fatal("unbounded recovery", err)
	}
	fast := func(uint64, string) DNSAnswer { return DNSAnswer{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.3")}} }
	if _, err := d.Addresses(ctx, 3, "y", fast); err != nil {
		t.Fatal("unrelated target blocked", err)
	}
	if _, err := d.Addresses(ctx, 4, "x", fast); err != nil {
		t.Fatal("cross-link reuse", err)
	}
	close(release)
	awaitDNS(t, &d, 0, 0)
	if _, err := d.Addresses(ctx, 3, "x", fast); err != nil {
		t.Fatal("slots did not recover", err)
	}
}

func TestAndroidDNSDetachAndClassify(t *testing.T) {
	var d DirectDNS
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	old := make(chan struct{})
	go func() {
		_, err := d.Addresses(ctx, 3, "x", func(uint64, string) DNSAnswer { <-old; return DNSAnswer{} })
		done <- err
	}()
	awaitDNS(t, &d, 1, 1)
	cancel()
	if !errors.Is(<-done, context.Canceled) {
		t.Fatal("orphan did not detach")
	}
	var calls atomic.Int32
	retry := func(uint64, string) DNSAnswer {
		if calls.Add(1) == 1 {
			return DNSAnswer{Temporary: true}
		}
		return DNSAnswer{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.3")}}
	}
	if ips, err := d.Addresses(context.Background(), 3, "x", retry); err != nil || len(ips) != 1 || calls.Load() != 2 {
		t.Fatal("temporary recovery", err)
	}
	close(old)
	awaitDNS(t, &d, 0, 0)
	empty := func(uint64, string) DNSAnswer { calls.Add(1); return DNSAnswer{} }
	if _, err := d.Addresses(context.Background(), 3, "empty", empty); !errors.Is(err, errDNS) || calls.Load() != 3 {
		t.Fatal("empty result was retried", err)
	}
	if _, err := d.Addresses(context.Background(), 3, "2001:db8::1", empty); err != nil || calls.Load() != 3 {
		t.Fatal("literal invoked DNS")
	}
}

// Use production timeouts for the actual TCP and UDP caller budgets. A slow
// resolver is simulated locally and no packet leaves this test process.
func TestAndroidDNSProductionBudget(t *testing.T) {
	var d DirectDNS
	gate := make(chan struct{})
	defer func() {
		if gate != nil {
			close(gate)
		}
	}()
	var stalled, healthy atomic.Int32
	fast := netip.MustParseAddr("192.0.2.8")
	native := func(_ uint64, host string) DNSAnswer {
		if host == "recover.test" {
			if healthy.Add(1) == 2 {
				return DNSAnswer{IPs: []netip.Addr{fast}}
			}
		} else {
			stalled.Add(1)
		}
		<-gate
		return DNSAnswer{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	udp, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	start := time.Now()
	type result struct {
		label   string
		elapsed time.Duration
		err     error
		ips     []netip.Addr
	}
	results := make(chan result, 3)
	call := func(c context.Context, label, host string) {
		ips, err := d.Addresses(c, 1, host, native)
		results <- result{label, time.Since(start), err, ips}
	}
	go call(ctx, "TCP", "stall.test")
	go call(udp, "UDP", "stall.test")
	go call(ctx, "recovery", "recover.test")
	for i := 0; i < 3; i++ {
		v := <-results
		t.Log(v.label, v.elapsed, v.err)
		if v.label == "recovery" {
			if v.err != nil || len(v.ips) != 1 || v.ips[0] != fast || v.elapsed < 2*time.Second || v.elapsed >= 4*time.Second {
				t.Fatal(v)
			}
		} else if !errors.Is(v.err, errDNSTimeout) || v.elapsed < 3900*time.Millisecond || v.elapsed >= 5*time.Second {
			t.Fatal(v)
		}
	}
	if stalled.Load() != 2 || healthy.Load() != 2 {
		t.Fatal(stalled.Load(), healthy.Load())
	}
	close(gate)
	awaitDNS(t, &d, 0, 0)
	gate = nil
}

func TestAndroidOwnerBurstIsolation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	r := NewAppRouter(true, true, func(_, dst net.Addr) Ownership {
		if dst.(*net.UDPAddr).Port == 80 {
			return Ownership{UID: 7, HasPackage: true}
		}
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return Ownership{UID: -1}
	}, nil)
	r.StartDiagnostics(t.TempDir())
	defer r.Close()
	results := make(chan int, 13)
	send := func(i int, dst string) {
		b := buf.As([]byte{1})
		r.enqueue(appPacket{meta: request(dst), data: b, normal: func() { b.Release(); results <- i }})
	}
	send(0, "192.0.2.1:443")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no classification")
	}
	for i := 1; i < 12; i++ {
		send(i, "192.0.2.1:443")
	}
	send(12, "192.0.2.1:80")
	select {
	case got := <-results:
		if got != 12 {
			t.Error("another tuple blocked", got)
		}
	case <-time.After(time.Second):
		t.Error("same source port blocked")
	}
	close(release)
	for i := 0; i < 12; i++ {
		select {
		case got := <-results:
			if got != i {
				t.Fatal("packet order", got, i)
			}
		case <-time.After(time.Second):
			t.Fatal("missing packet", i)
		}
	}
	if calls.Load() != 14 {
		t.Fatal("expected 12 fresh checks and one pair of retries", calls.Load())
	}
	r.health.mu.Lock()
	defer r.health.mu.Unlock()
	var count int
	for _, e := range r.health.events {
		if e.Name == "UDP UID unknown" {
			count += e.Count
			if e.Owner == nil || e.Owner.Tuples != 1 || e.Owner.Route != "normal" || e.Owner.HadFlow {
				t.Fatal("incorrect outcome", e)
			}
		}
	}
	if count != 12 {
		t.Fatal(count)
	}
}

func TestAndroidOwnerReset(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var stale atomic.Int32
	r := NewAppRouter(true, true, func(_, dst net.Addr) Ownership {
		close(entered)
		<-release
		return Ownership{UID: 8, HasPackage: true, Direct: true}
	}, nil)
	defer r.Close()
	r.enqueue(appPacket{meta: request("192.0.2.1:443"), data: buf.As([]byte{1}), normal: func() { stale.Add(1) }, init: func(network.PacketConn) network.PacketWriter { stale.Add(1); return nil }})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("missing callback")
	}
	r.SetNetwork(2, "", false)
	close(release)
	until := time.Now().Add(time.Second)
	for {
		r.mu.Lock()
		empty := r.queued == 0 && len(r.lanes) == 0
		r.mu.Unlock()
		if empty {
			break
		}
		if time.Now().After(until) {
			t.Fatal("stale lane retained")
		}
		time.Sleep(time.Millisecond)
	}
	if stale.Load() != 0 {
		t.Fatal("stale packet escaped")
	}
}

func TestAndroidTCPStagger(t *testing.T) {
	var d DirectDNS
	ips := []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	first, second := net.Pipe()
	defer second.Close()
	a, b := net.Pipe()
	defer b.Close()
	start := time.Now()
	winner, err := d.raceTCP(ctx, ips, func(c context.Context, ip netip.Addr) (net.Conn, error) {
		if ip.Is6() {
			<-c.Done()
			return first, nil
		}
		return a, nil
	}, 15*time.Millisecond)
	if err != nil || winner != a || time.Since(start) < 15*time.Millisecond {
		t.Fatal("wrong winner", err)
	}
	defer winner.Close()
	second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("late socket retained", err)
	}
	var calls atomic.Int32
	fail := func(context.Context, netip.Addr) (net.Conn, error) { calls.Add(1); return nil, syscall.ECONNREFUSED }
	if _, err := d.raceTCP(ctx, ips, fail, 2*time.Second); !errors.Is(err, syscall.ECONNREFUSED) || calls.Load() != 2 {
		t.Fatal("fast fallback", err)
	}
	if _, err := d.DialTCP(ctx, nil, fail); !errors.Is(err, errDNS) {
		t.Fatal("empty", err)
	}
	cancel()
	if _, err := d.DialTCP(ctx, ips, fail); !errors.Is(err, context.Canceled) || calls.Load() != 2 {
		t.Fatal("cancel", err)
	}
}

func TestAndroidTCPCapAndDeadline(t *testing.T) {
	var d DirectDNS
	var active, started atomic.Int32
	ips := make([]netip.Addr, 16)
	for i := range ips {
		ips[i] = netip.MustParseAddr("192.0.2.1")
	}
	ctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	_, err := d.raceTCP(ctx, ips, func(c context.Context, ip netip.Addr) (net.Conn, error) {
		started.Add(1)
		if active.Add(1) > 2 {
			t.Error("parallelism exceeded")
		}
		defer active.Add(-1)
		<-c.Done()
		return nil, c.Err()
	}, time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || started.Load() != 2 {
		t.Fatal("deadline", err, started.Load())
	}
}

func TestAndroidOwnerConflictAndPrivacy(t *testing.T) {
	for _, tc := range []struct {
		code   int
		reason string
	}{{-1, "unknown"}, {-2, "permission"}, {-3, "unavailable"}, {-4, "bridge"}} {
		if ownerReason(Ownership{UID: tc.code}) != tc.reason {
			t.Fatal(tc)
		}
	}
	dir := t.TempDir()
	var calls atomic.Int32
	r := NewAppRouter(true, true, func(_, _ net.Addr) Ownership {
		if calls.Add(1) == 1 {
			return Ownership{UID: -1}
		}
		return Ownership{UID: 56789123, HasPackage: true, Direct: true}
	}, nil)
	r.StartDiagnostics(dir)
	m := request("192.0.2.1:443")
	k := udpTuple{m.Source.AddrPort(), m.Destination.AddrPort()}
	cancelled, normal := make(chan struct{}), make(chan struct{})
	r.flows[k] = &appFlow{uid: 12345678, cancel: func() { close(cancelled) }}
	b := buf.As([]byte{1})
	r.enqueue(appPacket{meta: m, data: b, normal: func() { b.Release(); close(normal) }})
	select {
	case <-normal:
	case <-time.After(time.Second):
		t.Fatal("stale flow bypass")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("old flow still present")
	}
	r.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "embedded-zerotier", "direct-health.json"))
	var rows []directEvent
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 2 || rows[0].Owner == nil || rows[0].Owner.Reason != "changed" || !rows[0].Owner.HadFlow || rows[0].Owner.Route != "normal" {
		t.Fatal(string(raw), err)
	}
	for _, secret := range []string{":12345678,", ":56789123,", "192.0.2.1", "172.19.0.1", ":45678,"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("private tuple exported")
		}
	}
}

func TestAndroidTCPFirstAndSimultaneousSuccess(t *testing.T) {
	for _, both := range []bool{false, true} {
		var d DirectDNS
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
		a, b := net.Pipe()
		c, e := net.Pipe()
		var calls atomic.Int32
		ready := make(chan struct{})
		delay := time.Second
		if both {
			delay = time.Millisecond
		}
		conn, err := d.raceTCP(ctx, ips, func(attempt context.Context, ip netip.Addr) (net.Conn, error) {
			calls.Add(1)
			if ip == ips[0] {
				if both {
					select {
					case <-ready:
					case <-attempt.Done():
						return nil, attempt.Err()
					}
				}
				return a, nil
			}
			close(ready)
			return c, nil
		}, delay)
		if err != nil || conn == nil {
			t.Fatal(err)
		}
		if !both && (calls.Load() != 1 || conn != a) {
			t.Fatal("unnecessary second dial")
		}
		if both {
			other := e
			if conn == c {
				other = b
			}
			other.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := other.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal("extra connection", err)
			}
		}
		cancel()
		a.Close()
		b.Close()
		c.Close()
		e.Close()
	}
}

func TestAndroidGapRecovery(t *testing.T) {
	r := NewAppRouter(true, true, nil, nil)
	r.StartDiagnostics(t.TempDir())
	defer r.Close()
	now := time.Now()
	s := r.state.Load()
	d := &s.dns
	d.pending = make(map[queryKey]*directQuery)
	d.changed = make(chan struct{})
	var closed atomic.Int32
	for i, ttl := range []time.Duration{-time.Second, time.Minute} {
		r.flows[udpTuple{src: netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(i))}] = &appFlow{
			deadline: now.Add(ttl), cancel: func() { closed.Add(1) }}
		timer := time.AfterFunc(time.Hour, func() {})
		defer timer.Stop()
		d.pending[queryKey{handle: uint64(i)}] = &directQuery{timer: timer, deadline: now.Add(ttl), done: make(chan struct{})}
	}
	old := d.pending[queryKey{}]
	r.ServiceGap(2000, 0)
	if len(r.flows) != 2 || len(d.pending) != 2 {
		t.Fatal("normal interval triggered recovery")
	}
	r.ServiceGap(32312, 0)
	if len(r.flows) != 1 || len(d.pending) != 1 || !errors.Is(old.err, errDNSTimeout) || closed.Load() != 1 || s != r.state.Load() {
		t.Fatal("deadline isolation")
	}
	r.ServiceGap(2000, 80000)
	if len(r.flows) != 1 || len(d.pending) != 1 {
		t.Fatal("sleep invalidated healthy work")
	}
	r.health.mu.Lock()
	defer r.health.mu.Unlock()
	events := r.health.events
	a, b := events[len(events)-2].Pause, events[len(events)-1].Pause
	if a == nil || a.Flows != 1 || a.Pending != 1 || b == nil || b.Sleep != 80000 || b.Flows != 0 {
		t.Fatal(events)
	}
}

func TestAndroidExpiredDial(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c, err := timelyDial(context.Background(), a, nil)
	if c != a || err != nil {
		t.Fatal("valid connection rejected")
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if c, err = timelyDial(ctx, a, nil); c != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("late success escaped")
	}
	if a.SetDeadline(time.Now()) == nil {
		t.Fatal("late connection leaked")
	}
}

func TestAndroidDNSOnlyHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewAppRouter(false, false, nil, nil)
		r.health.dirty = make(chan struct{}, 1)
		defer r.Close()
		go r.MonitorCore()
		synctest.Wait()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if len(r.health.events) != 0 {
			t.Fatal("idle period misclassified")
		}
		h := ListenerHandler{apps: r}
		// Invalid wire data exercises the real relay failure path, without network access.
		var w network.PacketWriter
		h.relayDnsPacket(context.Background(), buf.As([]byte{1}), network.ReadWaitOptions{}, M.Socksaddr{}, nil, &w)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if len(r.health.events) != 1 || r.health.events[0].Name != "UDP DNS relay degraded" ||
			r.health.events[0].Pause.Failed != 1 || r.health.events[0].Pause.Queries != 1 {
			t.Fatal(r.health.events)
		}
		r.activity.failed.Add(1)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if len(r.health.events) != 1 {
			t.Fatal("unbounded degraded events")
		}
	})
}

func TestAndroidPackageCache(t *testing.T) {
	var c PackageCache
	start := time.Now()
	calls := 0
	answer := `{"packageName":"a","bypassProxy":true}`
	fetch := func(int) string { calls++; return answer }
	if c.Resolve(-1, fetch).BypassProxy || calls != 0 {
		t.Fatal("unknown UID")
	}
	for _, offset := range []time.Duration{0, 999 * time.Millisecond} {
		if !c.resolveAt(1, fetch, start.Add(offset)).BypassProxy || calls != 1 {
			t.Fatal("positive UID lookup not reused")
		}
	}
	answer = `{"packageName":"b","bypassProxy":false}`
	if c.resolveAt(1, fetch, start.Add(time.Second)).BypassProxy || calls != 2 {
		t.Fatal("sliding expiry")
	}
	answer = `{"packageName":"c","bypassProxy":true}`
	if !c.Resolve(129, fetch).BypassProxy || calls != 3 {
		t.Fatal("UID collision")
	}
	answer = `{"packageName":"b","bypassProxy":false}`
	if c.Resolve(1, fetch).BypassProxy || calls != 4 {
		t.Fatal("reused a different UID")
	}
	c.Reset()
	answer = `{"packageName":"b","bypassProxy":true}`
	if !c.Resolve(1, fetch).BypassProxy || calls != 5 {
		t.Fatal("same UID, new policy")
	}
	c.Reset()
	for _, bad := range []string{"", "{", `{"bypassProxy":true}`} {
		answer = bad
		if c.Resolve(1, fetch).BypassProxy {
			t.Fatal("unknown package bypassed")
		}
	}
	if calls != 8 {
		t.Fatal("cached negative lookup")
	}
	answer = `{"packageName":"a","bypassProxy":true}`
	c.resolveAt(1, fetch, start)
	answer = `{"packageName":"b","bypassProxy":false}`
	if c.resolveAt(1, fetch, start.Add(-time.Hour)).BypassProxy {
		t.Fatal("reused a future decision")
	}
}
