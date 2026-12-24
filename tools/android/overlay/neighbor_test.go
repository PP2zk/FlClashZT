package ztbridge

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestHistoricalNeighborResolution(t *testing.T) {
	const localMAC, oldMAC, newMAC = 0xeecca98a6340, 0xeedc89ba2310, 0xeedc89ba2311
	now := time.Unix(100, 0)
	for _, pair := range [][2]string{{"192.0.2.1", "192.0.2.2"}, {"2001:db8::1", "2001:db8::2"}} {
		local, hop := netip.MustParseAddr(pair[0]), netip.MustParseAddr(pair[1])
		for _, tc := range []string{"valid", "expired", "other network", "local change", "identity change", "bridged", "absent", "unready", "reassigned"} {
			t.Run(pair[0]+"/"+tc, func(t *testing.T) {
				h := make(addressHistory)
				l := link{ready: true, mac: localMAC, addresses: []netip.Prefix{netip.PrefixFrom(local, local.BitLen())}, waiting: make(neighborQueue), neighbors: make(map[netip.Addr]neighbor)}
				id := uint64(1)
				payload := []byte("queued IP packet")
				l.waiting.enqueue(now, hop, local, payload)
				if got := l.confirm(now, id, h, hop, oldMAC); !bytes.Equal(got, payload) {
					t.Fatal("initial resolution")
				}
				clear(l.neighbors)
				at := now.Add(time.Second)
				switch tc {
				case "expired":
					at = now.Add(time.Minute)
				case "other network":
					id++
				case "identity change":
					l.mac++
				case "local change":
					local = local.Next().Next()
					l.addresses[0] = netip.PrefixFrom(local, local.BitLen())
				case "bridged":
					v := h[id][hop]
					v.mac = 0x10dc89ba2310
					h[id][hop] = v
				case "absent":
					clear(h)
				case "unready":
					l.ready = false
				}
				l.waiting.enqueue(at, hop, local, payload)
				want := tc == "valid" || tc == "reassigned"
				for i := 0; i < 2; i++ {
					frames := 0
					used := l.resolve(at, id, h, local, hop, hintIO{read: func(uint64, uint64) hintState { return hintTracked | hintSubmitted }, note: func(string, hintRetry) {}, send: func(mac uint64, b []byte, token uint64) {
						frames++
						if bytes.Contains(b, payload) {
							t.Fatal("payload escaped")
						}
						if frames == 1 {
							if mac&0x010000000000 == 0 {
								t.Fatal("normal resolution missing")
							}
						} else if mac != oldMAC {
							t.Fatal("wrong hint destination")
						}
						if hop.Is4() {
							if len(b) != 28 || b[7] != 1 || !bytes.Equal(b[24:], hop.AsSlice()) || !bytes.Equal(b[14:18], local.AsSlice()) {
								t.Fatal("bad ARP")
							}
						} else {
							target, ok := parseNeighbor(b, l.mac)
							if target != hop || !ok || b[40] != neighborSolicitation || (frames == 2 && !bytes.Equal(b[24:40], hop.AsSlice())) {
								t.Fatal("bad NS")
							}
						}
					}})
					if used != (want && i == 0) || frames != map[bool]int{true: 2, false: 1}[used] || len(l.neighbors) != 0 || len(l.waiting) != 1 {
						t.Fatal("hint budget or premature forwarding", used, frames)
					}
				}
				if !want {
					return
				}
				owner := uint64(oldMAC)
				if tc == "reassigned" {
					owner = newMAC
				}
				if got := l.confirm(at, id, h, hop, owner); !bytes.Equal(got, payload) || l.neighbors[hop].mac != owner || h[id][hop].mac != owner {
					t.Fatal("current owner not used")
				}
				if l.confirm(at, id, h, hop, oldMAC) != nil || l.neighbors[hop].mac != owner {
					t.Fatal("unsolicited reply")
				}
				l.waiting.enqueue(at, hop, local, payload)
				if l.confirm(at.Add(neighborLifetime), id, h, hop, oldMAC) != nil || l.neighbors[hop].mac != owner {
					t.Fatal("expired demand")
				}
			})
		}
	}
}

func TestResolutionTrace(t *testing.T) {
	j := openPathJournal(t.TempDir())
	defer j.close()
	w := pathWatch{journal: j}
	d := destination{1, netip.MustParseAddr("192.0.2.2")}
	l := link{mac: 0xeecca98a6340, neighbors: make(map[netip.Addr]neighbor)}
	now := time.Unix(100, 0)
	w.sent(now, d)
	w.hint(d, "neighbor_hint", hintRetry{attempts: 1})
	for sec := 1; sec <= 6; sec++ {
		at := now.Add(time.Duration(sec) * time.Second)
		w.sent(at, d)
		w.check(at, func(_ destination, _ time.Time, retire bool) inspection {
			if retire {
				t.Fatal("unresolved neighbor retired")
			}
			return l.inspect(at, d.hop, func(mac uint64) inspection {
				if mac != 0 {
					t.Fatal("stale MAC")
				}
				return anyHeard
			})
		})
	}
	now = now.Add(7 * time.Second)
	w.confirmed(d, now)
	for sec := 1; sec <= 6; sec++ {
		at := now.Add(time.Duration(sec) * time.Second)
		w.sent(at, d)
		w.check(at, func(_ destination, _ time.Time, retire bool) inspection {
			if retire || sec != 2 && sec != 6 {
				t.Fatal("bad timer or control-only retirement", sec)
			}
			if sec == 2 {
				return mappedPeer | targetHeard | anyHeard
			}
			return mappedPeer | pathProbed
		})
	}
	if len(w.pending) != 1 {
		t.Fatal("premature success")
	}
	at := now.Add(10 * time.Second)
	w.sent(at, d)
	w.check(at, func(_ destination, since time.Time, retire bool) inspection {
		if !retire || at.Sub(since) != 4*time.Second {
			t.Fatal("missed first real probe")
		}
		return mappedPeer | targetHeard | anyHeard
	})
	w.received(now.Add(11*time.Second), d, func() inspection { return viaDirect })
	expected := []string{"neighbor_hint", "neighbor_missing", "neighbor_missing", "neighbor_confirmed", "target_heard", "path_probed", "target_heard", "target_traffic"}
	if len(w.pending) != 0 || len(j.rows) != len(expected) {
		t.Fatal(j.rows)
	}
	for i, name := range expected {
		if j.rows[i].Event != name || j.rows[i].Trace != j.rows[0].Trace || j.rows[i].Trace == 0 {
			t.Fatal(j.rows)
		}
	}
}

func TestLiveNeighborInspection(t *testing.T) {
	now := time.Unix(100, 0)
	hop := netip.MustParseAddr("192.0.2.2")
	const remote = 0xeedc89ba2310
	for _, tc := range []struct {
		mac   uint64
		ttl   time.Duration
		pass  uint64
		event string
	}{
		{remote, 0, 0, "neighbor_missing"},
		{0x10dc89ba2310, time.Minute, 0, "neighbor_noncanonical"},
		{remote, time.Minute, remote, "sdk_peer_missing"},
	} {
		t.Run(tc.event, func(t *testing.T) {
			l := link{mac: 0xeecca98a6340, neighbors: map[netip.Addr]neighbor{hop: {tc.mac, now.Add(tc.ttl)}}}
			j := openPathJournal(t.TempDir())
			defer j.close()
			w := pathWatch{journal: j}
			d := destination{1, hop}
			w.sent(now, d)
			w.sent(now.Add(time.Second), d)
			w.check(now.Add(2*time.Second), func(destination, time.Time, bool) inspection {
				return l.inspect(now.Add(2*time.Second), hop, func(mac uint64) inspection {
					if mac != tc.pass {
						t.Fatal(mac)
					}
					return anyHeard
				})
			})
			if len(j.rows) != 1 || j.rows[0].Event != tc.event || !j.rows[0].PeerActivity {
				t.Fatal(j.rows)
			}
		})
	}
}
