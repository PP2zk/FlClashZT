package sing_tun

import (
	"bytes"
	"context"
	"errors"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/network"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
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
	r := NewAppRouter(true, false, func(net.Addr, net.Addr) (int, bool) { return 123, true }, func(ctx context.Context, handle uint64, network, host string, port uint16) (net.Conn, error) {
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
	r.SetNetwork(123)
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
	r.owner = func(net.Addr, net.Addr) (int, bool) { return -1, true }
	if ok, _ := r.tcp(nil, request("192.0.2.9:443")); ok {
		t.Fatal("unknown UID bypass")
	}
	if count.Load() != 3 {
		t.Fatal(count.Load())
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
func TestAndroidUDP(t *testing.T) {
	useMapper(t)
	var uid atomic.Int32
	uid.Store(123)
	var calls atomic.Int32
	r := NewAppRouter(true, false, func(net.Addr, net.Addr) (int, bool) { v := int(uid.Load()); return v, v > 0 }, func(ctx context.Context, handle uint64, network, host string, port uint16) (net.Conn, error) {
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
	r.SetNetwork(1)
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
	uid.Store(124)
	send("198.18.0.5:443", 1232)
	r.SetNetwork(2)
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
}

func TestAndroidSlowLookup(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	r := NewAppRouter(true, true, func(net.Addr, net.Addr) (int, bool) { return 123, true }, func(ctx context.Context, handle uint64, network, host string, port uint16) (net.Conn, error) {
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
	r.SetNetwork(1)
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
	r.SetNetwork(2)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stale lookup")
	}
}
