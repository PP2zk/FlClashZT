package ztbridge

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPeerVirtualAddresses(t *testing.T) {
	now := time.Unix(100, 0)
	const self, peer = 0x0102030405, 0x1122334455
	// SDK virtual MACs on network 0123456789abcdef.
	const localMAC, remoteMAC = 0xeecca98a6340, 0xeedc89ba2310
	ip := netip.MustParseAddr
	valid := neighbor{remoteMAC, now.Add(time.Minute)}
	got := make(peerAddresses)
	got.collect(now, self, localMAC, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}, map[netip.Addr]neighbor{
		ip("192.0.2.1"):   valid,
		ip("192.0.2.2"):   valid,
		ip("2001:db8::2"): valid,
		ip("192.0.2.3"):   {remoteMAC, now},
		ip("192.0.2.4"):   {0x10dc89ba2310, valid.expires},
		ip("192.0.2.5"):   {localMAC, valid.expires},
		ip("fe80::2"):     valid,
	})
	// Different network mask, same peer, including one repeated IP.
	got.collect(now, self, 0x020102030405, nil, map[netip.Addr]neighbor{
		ip("192.0.2.2"): {0x021122334455, valid.expires},
		ip("192.0.2.6"): {0x021122334455, valid.expires},
	})
	raw, err := json.Marshal(got.forPeer(peer))
	if err != nil || len(got) != 1 || string(raw) != `["192.0.2.2","192.0.2.6","2001:db8::2"]` {
		t.Fatalf("unexpected peer addresses: %s (%v), %v", raw, err, got)
	}
}

func TestPeerAddressHistory(t *testing.T) {
	const self, peer, localMAC = 0x0102030405, 0x1122334455, 0xeecca98a6340
	now := time.Unix(100, 0)
	ip := netip.MustParseAddr("192.0.2.2")
	entry := neighbor{0xeedc89ba2310, now.Add(time.Minute)}
	h := make(addressHistory)
	h.remember(1, ip, entry)
	neighbors := map[netip.Addr]neighbor{ip: entry}
	read := func(at time.Time, network uint64, id uint64) ([]netip.Addr, []netip.Addr) {
		live, past := make(peerAddresses), make(peerAddresses)
		live.collect(at, self, localMAC, nil, neighbors)
		h.collect(network, self, localMAC, nil, past)
		current := live.forPeer(id)
		return current, past.historical(id, current)
	}
	if live, old := read(now, 1, peer); len(live) != 1 || len(old) != 0 {
		t.Fatal("current address duplicated")
	}
	if live, old := read(entry.expires, 1, peer); len(live) != 0 || len(old) != 1 || old[0] != ip {
		t.Fatal("expired address lost or still active")
	}
	clear(neighbors)
	if _, old := read(entry.expires, 2, peer); len(old) != 0 {
		t.Fatal("cross-network history")
	}
	if _, old := read(entry.expires, 1, peer); len(old) != 1 {
		t.Fatal("clearing forwarding table lost history")
	}
	entry.mac ^= 1
	h.remember(1, ip, entry)
	if _, old := read(entry.expires, 1, peer); len(old) != 0 {
		t.Fatal("old owner still shown")
	}
	if _, old := read(entry.expires, 1, peer^1); len(old) != 1 {
		t.Fatal("new owner missing")
	}
}

func TestAuthenticatedReceivePath(t *testing.T) {
	const now int64 = 50000
	for _, test := range []struct {
		received int64
		path     string
		latency  int
	}{
		{0, "UNKNOWN", -1},
		{now, "DIRECT", 17},
		{-now, "RELAY", -1},
		{now - 29999, "DIRECT", 17},
		{now - 30000, "UNKNOWN", -1},
		{-(now - 30000), "UNKNOWN", -1},
		{now + 1, "UNKNOWN", -1},
		{-now - 1, "UNKNOWN", -1},
	} {
		if p, l := receivedPath(now, test.received, 17); p != test.path || l != test.latency {
			t.Errorf("received %d: got %s/%d", test.received, p, l)
		}
	}
}

func TestStatusLeaseAndHistory(t *testing.T) {
	request := filepath.Join(t.TempDir(), "status.request")
	if statusRequested(request) {
		t.Fatal("no reader")
	}
	if err := os.WriteFile(request, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset time.Duration
		want   bool
	}{
		{-time.Second, true}, {-10 * time.Second, false}, {time.Minute, false},
	} {
		when := time.Now().Add(tc.offset)
		if err := os.Chtimes(request, when, when); err != nil {
			t.Fatal(err)
		}
		if statusRequested(request) != tc.want {
			t.Errorf("lease %v", tc.offset)
		}
	}
	h := eventHistory{}
	h.record("node_started")
	for i := 0; i < 32; i++ {
		h.record("network_config_changed")
	}
	if len(h) != 32 || h[0].Event != "network_config_changed" {
		t.Fatal("history not bounded")
	}
}

func TestStatusFeed(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "embedded-zerotier")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.request"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "status.json")
	f := startStatusFeed(home)
	// Wait until the reader can actually consume a new document.
	select {
	case <-f.request:
		f.reply <- runtimeStatus{NodeID: "0000000001", PeerCount: 1, Peers: []peerStatus{{ID: "0000000002", Role: "LEAF", Path: "RELAY", Latency: -1}}}
	case <-time.After(4 * time.Second):
		f.close()
		t.Fatal("no sample requested")
	}
	deadline := time.Now().Add(2 * time.Second)
	var data []byte
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(name)
		if err == nil {
			data = b
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.close()
	var doc struct {
		Node  string           `json:"nodeId"`
		Peers []map[string]any `json:"peers"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Node != "0000000001" || len(doc.Peers) != 1 || doc.Peers[0]["path"] != "RELAY" || len(doc.Peers[0]) != 4 {
		t.Fatal("unexpected status schema")
	}
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("snapshot survived stop")
	}
}

func TestStatusFeedIdleResume(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "embedded-zerotier")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := startStatusFeed(home)
	defer f.close()
	quiet := func() {
		select {
		case <-f.request:
			f.reply <- runtimeStatus{}
			t.Fatal("sampled without a live lease")
		case <-time.After(1200 * time.Millisecond):
		}
	}
	path := filepath.Join(dir, "status.request")
	quiet()
	for i := 0; i < 2; i++ {
		if err := os.WriteFile(path, []byte("1"), 0600); err != nil {
			t.Fatal(err)
		}
		select {
		case <-f.request:
			f.reply <- runtimeStatus{}
		case <-time.After(3 * time.Second):
			t.Fatal("missed a new lease")
		}
		past := time.Now().Add(-time.Minute)
		if err := os.Chtimes(path, past, past); err != nil {
			t.Fatal(err)
		}
		quiet()
		if _, err := os.Stat(filepath.Join(dir, "status.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("stale snapshot")
		}
	}
}
