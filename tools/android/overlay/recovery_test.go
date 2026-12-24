package ztbridge

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUDPReaderRecovery(t *testing.T) {
	listen := func(port int) *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	old := listen(0)
	addr := old.LocalAddr().(*net.UDPAddr)
	failed := make(chan error, 1)
	wire := make(chan datagram, 1)
	go readSocket(old, wire, failed)
	old.Close()
	select {
	case err := <-failed:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reader exit was silent")
	}
	current := listen(addr.Port)
	newFailures := make(chan error, 1)
	go readSocket(current, wire, newFailures)
	// The other family from the retired generation also fails.
	readSocket(old, wire, failed)
	if _, err := listen(0).WriteToUDP([]byte("ok"), addr); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-wire:
		if string(p.body) != "ok" {
			t.Fatal("incorrect payload")
		}
	case err := <-newFailures:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("replacement cannot receive")
	}
}

func TestUnderlayChanges(t *testing.T) {
	p := netip.MustParsePrefix
	a, b, c, d := p("192.0.2.1/24"), p("192.0.2.2/24"), p("2001:db8::1/64"), p("2001:db8::2/64")
	old := []netip.Prefix{a, c}
	if lostAddresses(old, []netip.Prefix{d, c, a}) || lostAddresses(nil, old) {
		t.Fatal("unnecessary restart")
	}
	if !lostAddresses(old, []netip.Prefix{b, c}) || !lostAddresses(old, []netip.Prefix{a}) {
		t.Fatal("address loss missed")
	}
}

func TestDemandRecovery(t *testing.T) {
	d := destination{1, netip.MustParseAddr("192.0.2.1")}
	for _, tc := range []struct {
		name                string
		sendUntil           int
		reply, other, reset bool
		probes              int
	}{
		{"idle", -1, false, false, false, 0},
		{"single", 0, false, false, false, 0},
		{"burst", 2, false, false, false, 1},
		{"control traffic only", 40, true, true, false, 4},
		{"offline destination", 40, false, true, false, 4},
		{"node silent", 40, false, false, true, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var w pathWatch
			probes := 0
			reset := false
			for sec := 0; sec <= 40; sec++ {
				now := time.Unix(1000+int64(sec), 0)
				if sec <= tc.sendUntil {
					w.sent(now, d)
				}
				if w.check(now, func(dest destination, since time.Time, stale bool) inspection {
					if dest != d || (stale && (since.IsZero() || sec < 6)) {
						t.Fatal("unverified target or early retirement")
					}
					probes++
					var result inspection
					if tc.reply {
						result |= targetHeard
					}
					if tc.other {
						result |= anyHeard
					}
					return result
				}) {
					if sec < 30 {
						t.Fatal("early restart")
					}
					reset = true
					break
				}
			}
			if reset != tc.reset || probes != tc.probes {
				t.Fatalf("reset=%v probes=%d", reset, probes)
			}
		})
	}
}

func TestRecoveryBackoff(t *testing.T) {
	var b recoveryBackoff
	now := time.Now()
	for _, seconds := range []int{1, 2, 4, 8, 16, 30, 30} {
		b.failed(now)
		if b.until.Sub(now) != time.Duration(seconds)*time.Second {
			t.Fatal(b.delay)
		}
		now = b.until
	}
	b.failed(now.Add(2 * time.Minute))
	if b.delay != time.Second {
		t.Fatal("did not reset after healthy interval")
	}
}

func TestNeighborRetry(t *testing.T) {
	for _, pair := range [][2]string{{"10.0.0.1", "10.0.0.2"}, {"fd00::1", "fd00::2"}} {
		local, hop := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		q := make(neighborQueue)
		start := time.Now()
		count := 0
		send := func(src, dst netip.Addr) {
			if src != local || dst != hop {
				t.Fatal("wrong neighbor")
			}
			count++
		}
		if !q.enqueue(start, hop, local, []byte{1}) {
			t.Fatal("missing first probe")
		}
		for i := 1; i <= 40; i++ {
			q.retry(start.Add(time.Duration(i)*100*time.Millisecond), send)
		}
		if count != 2 || len(q) != 0 {
			t.Fatalf("retries=%d pending=%d", count, len(q))
		}
		q.enqueue(start, hop, local, []byte{1})
		q.retry(start.Add(time.Second), send)
		if q.enqueue(start.Add(1100*time.Millisecond), hop, local, []byte{2}) || q[hop].packet[0] != 2 {
			t.Fatal("retransmit should update the queued packet without a duplicate probe")
		}
		delete(q, hop) // neighbor learned
		q.retry(start.Add(2200*time.Millisecond), send)
		if count != 3 {
			t.Fatal("probe after resolution")
		}
	}
}

func TestNextNodeWake(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	var none time.Time
	at := func(ms int) time.Time { return now.Add(time.Duration(ms) * time.Millisecond) }
	for _, tc := range []struct {
		name                     string
		sdk                      int64
		live                     bool
		retry, snapshot, recheck time.Time
		waiting                  bool
		want                     time.Duration
	}{
		{"idle", 500, true, none, at(5000), none, false, 500},
		{"early SDK", 60, true, none, none, none, false, 60},
		{"handover", 500, true, at(300), none, none, false, 300},
		{"reopen after failure", 0, false, at(30000), at(-5), none, false, 30000},
		{"port revalidation", 500, true, none, at(400), at(220), false, 220},
		{"path persistence", 500, true, none, at(90), none, false, 90},
		{"neighbor", 500, true, none, none, none, true, 100},
		{"due", 500, true, at(-5), none, none, false, 0},
		{"stale SDK", -1, true, none, none, none, false, 100},
		{"clock change", 60000, true, none, none, none, false, 5000},
	} {
		got := nextNodeWake(now, now.UnixMilli()+tc.sdk, tc.live, tc.retry, tc.snapshot, tc.recheck, tc.waiting)
		if got != tc.want*time.Millisecond {
			t.Errorf("%s got %v, want %d ms", tc.name, got, tc.want)
		}
	}
}

func TestShortDemandIsolation(t *testing.T) {
	d := destination{1, netip.MustParseAddr("192.0.2.1")}
	other := destination{2, netip.MustParseAddr("2001:db8::2")}
	for _, reply := range []bool{false, true} {
		var w pathWatch
		start := time.Unix(1000, 0)
		attempts := 0
		for sec := 0; sec < 12; sec++ {
			now := start.Add(time.Duration(sec) * time.Second)
			if sec == 0 || sec == 3 || sec == 6 {
				w.sent(now, d)
			}
			if reply && sec == 4 {
				w.received(now, d, func() inspection { return viaDirect })
			}
			w.sent(now, other)
			if w.check(now, func(k destination, since time.Time, stale bool) inspection {
				if k == other {
					return targetHeard | anyHeard
				}
				attempts++
				if attempts == 1 {
					if stale || !since.Equal(start) || sec < 2 || sec > 3 {
						t.Fatalf("first check at %d", sec)
					}
					return anyHeard | mappedPeer | pathProbed
				}
				if !stale || now.Sub(since) < 4*time.Second || sec > 8 {
					t.Fatalf("stale check at %d", sec)
				}
				return anyHeard | mappedPeer | pathRetired
			}) {
				t.Fatal("healthy peer disrupted")
			}
		}
		if attempts != map[bool]int{true: 1, false: 2}[reply] {
			t.Fatal(reply, attempts)
		}
	}
}
