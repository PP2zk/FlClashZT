package ztbridge

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPublicRecovery(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "embedded-zerotier"), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	networks := []networkConfig{{id: 5}}
	hop := netip.MustParseAddr("10.1.1.2")
	d := destination{5, hop}
	const mac = 0xee123456789a
	l := link{ready: true, mac: 0xee123456789b, neighbors: map[netip.Addr]neighbor{hop: {mac, now.Add(time.Minute)}}}
	h := openPublic(home, "self", now, networks)
	v4 := netip.MustParseAddrPort("8.8.8.8:4567")
	v6 := netip.MustParseAddrPort("[2606:4700:4700::1111]:4567")
	ok := func() bool { return true }
	for _, a := range []string{"[fe80::1]:9", "192.168.2.3:9", "100.64.2.3:9", "198.18.1.1:9", "127.0.0.1:9", "[fd00::1]:9", "8.8.8.8:0"} {
		h.remember(now, d, &l, mac, netip.MustParseAddrPort(a), ok)
	}
	h.remember(now, d, &l, mac, v4, func() bool { return false })
	h.remember(now, d, &l, mac+2, v4, ok)
	if len(h.paths) != 0 {
		t.Fatal("unverified path learned")
	}
	h.remember(now, d, &l, mac, v4, ok)
	h.remember(now, d, &l, mac, v6, ok)
	h.save(now)
	clear(l.neighbors)
	if len(openPublic(home, "other", now, networks).paths) != 0 || len(openPublic(home, "self", now, nil).paths) != 0 || len(openPublic(home, "self", now.Add(publicTTL), networks).paths) != 0 {
		t.Fatal("scope/expiry")
	}
	h = openPublic(home, "self", now, networks)
	if _, yes := h.candidate(now, d, &l, mac+2); yes {
		t.Fatal("conflicting peer")
	}
	n := publicRecovery{public: h, generation: 1}
	linkInfo := &underlay{handle: 1, device: "link", internetV6: true, addresses: []netip.Prefix{netip.MustParsePrefix("10.1.1.1/24"), netip.MustParsePrefix("2001:db8::1/64")}}
	n.linkChanged(nil, linkInfo)
	journal := openPathJournal(home)
	defer journal.close()
	n.watch.journal = journal
	var sent []netip.AddrPort
	var trace uint32
	run := func(sec int) {
		at := now.Add(time.Duration(sec) * time.Second)
		n.recoverPeer(at, d, &l, 0, func(m uint64, id uint32) {
			if m != mac || id == 0 {
				t.Fatal("binding")
			}
			trace = id
		}, func(m uint64, a netip.AddrPort) probeResult {
			if m != mac {
				t.Fatal("peer")
			}
			sent = append(sent, a)
			if a == v4 {
				return probeSent
			}
			return probeFailed
		})
	}
	run(0)
	if len(sent) > 0 || trace != 0 {
		t.Fatal("idle")
	}
	for sec := 0; sec < 30; sec++ {
		n.watch.sent(now.Add(time.Duration(sec)*time.Second), d)
		run(sec)
		if sec == 1 {
			n.watch.confirmed(d, now.Add(time.Second))
		}
	}
	if !slices.Equal(sent, []netip.AddrPort{v4, v6, v4, v6, v4, v6, v4, v6}) || len(l.neighbors) != 0 {
		t.Fatal(sent)
	}
	if journal.rows[0].Event != "public_probe" || journal.rows[1].Event != "public_skipped" {
		t.Fatal(journal.rows)
	}
	n.complete(now.Add(31*time.Second), d, mac, func() inspection { return viaDirect })
	run(32)
	if len(sent) != 8 {
		t.Fatal("probe after success")
	}
	// A healthy refresh is suppressed, a new stall can retry, and two
	// destinations for the same peer share a budget.
	n.watch.sent(now.Add(32*time.Second), d)
	run(32)
	if len(sent) != 8 {
		t.Fatal("healthy refresh")
	}
	run(34)
	if len(sent) != 10 {
		t.Fatal("new stalled demand")
	}
	run(34)
	if len(sent) != 10 {
		t.Fatal("duplicate")
	}
	n.watch.sent(now.Add(36*time.Second), d)
	run(36)
	if len(sent) != 12 {
		t.Fatal("new episode retained long backoff")
	}
	// Availability changes only reset affected families, including on the same handle.
	changed := *linkInfo
	changed.internetV6 = false
	n.linkChanged(linkInfo, &changed)
	n.watch.sent(now.Add(38*time.Second), d)
	run(38)
	if len(sent) != 12 {
		t.Fatal("unchanged IPv4 or unavailable IPv6 probed")
	}
	n.linkChanged(&changed, linkInfo)
	run(38)
	if len(sent) != 13 || sent[12] != v6 {
		t.Fatal("IPv6 did not resume")
	}
	fresh := netip.MustParseAddrPort("1.1.1.1:9993")
	n.offers = func(_, _ uint64, _ uint32, _ time.Time, i int) netip.AddrPort {
		if i == 0 {
			return fresh
		}
		return netip.AddrPort{}
	}
	run(39)
	if len(sent) != 15 || sent[13] != fresh || sent[14] != v4 {
		t.Fatal("changed rendezvous", sent)
	}
	note := journal.rows[len(journal.rows)-2].Probe
	if note.Source != "rendezvous" || note.History != "different" || note.Offer != "same" {
		t.Fatal(note)
	}
	// A second hop must not double the shared probes. A different peer can probe.
	at := now.Add(39 * time.Second)
	other := destination{d.network, hop.Next()}
	n.watch.sent(at, other)
	n.recoverPeer(at, other, &l, mac, func(uint64, uint32) {}, func(uint64, netip.AddrPort) probeResult {
		t.Fatal("duplicate probe")
		return probeSkipped
	})
	n.recoverPeer(at, other, &l, mac+2, func(uint64, uint32) {}, func(peer uint64, a netip.AddrPort) probeResult {
		if peer != mac+2 || a != fresh {
			t.Fatal("wrong peer candidate")
		}
		sent = append(sent, a)
		return probeSent
	})
	if len(n.budgets) != 2 || len(sent) != 16 {
		t.Fatal("scope")
	}

	run(44)
	if len(sent) != 16 {
		t.Fatal("stale demand")
	}
	h.invalidate(d, mac+2)
	if len(h.paths) != 0 {
		t.Fatal("reassignment")
	}
}

func TestLateRelayAfterHintExpiry(t *testing.T) {
	now := time.Now()
	local := netip.MustParseAddr("10.0.0.1")
	hop := local.Next()
	l := link{ready: true, mac: 0xee123456789b, addresses: []netip.Prefix{netip.PrefixFrom(local, 24)}}
	h := make(addressHistory)
	h.remember(1, hop, historicalNeighbor{neighbor: neighbor{0xee123456789a, now.Add(21 * time.Second)}, local: local, localMAC: l.mac})
	var sends, late []int
	for sec := 0; sec < 64; sec++ {
		l.resolve(now.Add(time.Duration(sec)*time.Second), 1, h, local, hop, hintIO{
			send: func(_ uint64, _ []byte, token uint64) {
				if token != 0 {
					sends = append(sends, sec)
				}
			},
			read: func(uint64, uint64) hintState {
				s := hintTracked | hintRelay | hintSubmitted
				if sec >= 55 {
					s |= hintRxRelay
				}
				return s
			},
			note: func(name string, r hintRetry) {
				if name == "hint_state" && r.state&hintRxRelay != 0 {
					late = append(late, sec)
				}
			},
		})
	}
	if !slices.Equal(sends, []int{0, 4, 12}) || !slices.Equal(late, []int{55}) {
		t.Fatal(sends, late)
	}
}
func TestWireJournal(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "embedded-zerotier"), 0700); err != nil {
		t.Fatal(err)
	}
	j := openPathJournal(home)
	j.wire(time.Now().UnixMilli(), 2, 0x0123456789abcdef, 10, 6, int(hintRelay), 1, 1)
	j.close()
	j = openPathJournal(home)
	defer j.close()
	if len(j.rows) != 1 || j.rows[0].Wire.Tag != "809ce77f946f" || j.rows[0].Wire.Slot != 1 || j.rows[0].Wire.Kind != "solicitation" || j.rows[0].Path != "RELAY" {
		t.Fatal(j.rows)
	}
}

func TestProbeAccounting(t *testing.T) {
	now := time.Now()
	a := netip.MustParseAddrPort("1.1.1.1:9993")
	var b probeBudget
	var calls []int
	for i := 0; i <= 130; i++ {
		b.attempt(now.Add(time.Duration(i)*time.Second), a, a, func(source string, ep netip.AddrPort) probeResult {
			calls = append(calls, i)
			if i == 0 {
				return probeLookup
			}
			if i == 2 {
				return probeFailed
			}
			return probeSent
		})
		if i < 6 && b.tries != 0 {
			t.Fatal("charged unsent probe")
		}
	}
	if !slices.Equal(calls, []int{0, 2, 6, 8, 12, 20, 36, 68, 128}) {
		t.Fatal(calls)
	}
	prev := &underlay{device: "a", handle: 1, addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.0.2/24")}}
	next := *prev
	next.addresses = slices.Clone(prev.addresses)
	slices.Reverse(next.addresses)
	if familyChanged(prev, &next, 0) {
		t.Fatal("address order")
	}
	next.device = "b"
	if !familyChanged(prev, &next, 0) {
		t.Fatal("new device")
	}
}
