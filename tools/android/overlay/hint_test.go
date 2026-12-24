package ztbridge

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestHintRetryOnDemand(t *testing.T) {
	for _, tc := range []struct {
		name   string
		states map[int]hintState
		want   []int
	}{
		{"loss", map[int]hintState{0: hintTracked | hintSubmitted}, []int{0, 4, 12, 28, 44}},
		{"identity", map[int]hintState{0: hintTracked | hintFailed, 1: hintTracked | hintIdentity | hintFailed}, []int{0, 2, 10, 26, 42}},
		{"upstream", map[int]hintState{0: hintTracked | hintIdentity | hintFailed, 3: hintTracked | hintIdentity | hintUpstream | hintFailed}, []int{0, 3, 11, 27, 43}},
		{"queued", map[int]hintState{0: hintTracked | hintQueued, 2: hintTracked | hintQueued | hintUpstream, 7: hintTracked | hintUpstream | hintSubmitted | hintRelay}, []int{0, 9, 17, 33, 49}},
		{"queue drop", map[int]hintState{0: hintTracked | hintQueued, 6: hintTracked | hintDropped}, []int{0, 6, 14, 30, 46}},
		{"reopen", map[int]hintState{0: hintTracked | hintQueued, 2: 0}, []int{0, 6, 14, 30, 46}},
		{"still queued", map[int]hintState{0: hintTracked | hintWaiting, 2: hintTracked | hintQueued, 60: hintTracked | hintDropped}, []int{0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const mac = 0xeedc89ba2310
			at := time.Unix(100, 0)
			local := netip.MustParseAddr("192.0.2.1")
			hop := local.Next()
			l := link{ready: true, mac: 0xeecca98a6340, addresses: []netip.Prefix{netip.PrefixFrom(local, 24)}}
			h := make(addressHistory)
			expiry := at.Add(time.Minute)
			h.remember(1, hop, historicalNeighbor{neighbor: neighbor{mac, expiry}, local: local, localMAC: l.mac})
			var got []int
			var state hintState
			var last uint64
			normal := 0
			for sec := 0; sec <= 65; sec++ {
				if v, ok := tc.states[sec]; ok {
					state = v
				}
				l.resolve(at.Add(time.Duration(sec)*time.Second), 1, h, local, hop, hintIO{
					read: func(m, token uint64) hintState {
						if m != mac || token != last {
							t.Fatal("wrong lookup")
						}
						return state
					},
					note: func(event string, r hintRetry) {
						if r.attempts != len(got) {
							t.Fatal(event, r)
						}
					},
					send: func(m uint64, data []byte, token uint64) {
						if token == 0 {
							normal++
							return
						}
						if token == last || m != mac {
							t.Fatal("wrong target or repeated token")
						}
						last = token
						got = append(got, sec)
					},
				})
			}
			if normal != 66 || !slices.Equal(got, tc.want) || h[1][hop].expires != expiry || len(l.neighbors) != 0 {
				t.Fatalf("normal=%d attempts=%v expected=%v", normal, got, tc.want)
			}
		})
	}
}

func TestHintJournalRestart(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "embedded-zerotier"), 0700); err != nil {
		t.Fatal(err)
	}
	j := openPathJournal(home)
	r := hintRetry{attempts: 1, state: hintTracked | hintQueued}
	j.hint("neighbor_hint", 1, r)
	r.state = hintTracked | hintIdentity | hintUpstream | hintSubmitted | hintRelay | hintRxDirect
	j.hint("hint_state", 1, r)
	j.close()
	j = openPathJournal(home)
	defer j.close()
	if len(j.rows) != 2 || j.rows[0].Hint.Tx != "queued" {
		t.Fatal(j.rows)
	}
	h := j.rows[1].Hint
	if !h.Identity || !h.Upstream || h.Route != "RELAY" || h.FirstRX != "DIRECT" || h.Tx != "submitted" {
		t.Fatal(h)
	}
}
