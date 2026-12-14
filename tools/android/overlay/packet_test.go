package ztbridge

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func pseudoHeader(packet []byte) []byte {
	header := append([]byte{}, packet[12:20]...)
	header = append(header, 0, packet[9])
	header = binary.BigEndian.AppendUint16(header, uint16(len(packet)-20))
	return append(header, packet[20:]...)
}

func TestTranslateIPv4Checksums(t *testing.T) {
	for _, proto := range []byte{6, 17} {
		for _, offset := range []int{12, 16} {
			pkt := make([]byte, 43)
			pkt[0], pkt[8], pkt[9] = 0x45, 64, proto
			binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
			copy(pkt[12:], []byte{172, 19, 0, 1, 192, 168, 191, 175})
			copy(pkt[20:], []byte{0xba, 0xcd, 0, 22})
			position := 36
			if proto == 17 {
				position = 26
				binary.BigEndian.PutUint16(pkt[24:], uint16(len(pkt)-20))
			}
			copy(pkt[40:], []byte{0x99, 0xab, 0xed})
			binary.BigEndian.PutUint16(pkt[position:], checksum(pseudoHeader(pkt)))
			binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:20]))
			newIP := netip.MustParseAddr("192.168.77.196")
			if !translateIPv4(pkt, offset, newIP) || netip.AddrFrom4([4]byte(pkt[offset:offset+4])) != newIP {
				t.Fatalf("failed IPv4 translation: protocol %d, offset %d", proto, offset)
			}
			if checksum(pkt[:20]) != 0 || checksum(pseudoHeader(pkt)) != 0 {
				t.Fatalf("invalid translated checksums: protocol %d, offset %d", proto, offset)
			}
		}
	}
}

func TestManagedRouteUsesLongestPrefix(t *testing.T) {
	zone := netip.MustParsePrefix("192.168.77.0/24")
	specific := netip.MustParsePrefix("192.168.77.0/25")
	defaultVia := netip.MustParseAddr("192.168.77.1")
	specialVia := netip.MustParseAddr("192.168.77.8")
	target := netip.MustParseAddr("192.168.77.51")
	outside := netip.MustParseAddr("203.0.113.51")
	routes := []route{{zone, defaultVia}, {specific, specialVia}}
	networks := []networkConfig{{1, []netip.Prefix{zone}}}
	if networkFor(networks, target) != 1 || nextHop(routes, target) != specialVia {
		t.Fatal("a guarded destination must use the most specific managed route")
	}
	if networkFor(networks, outside) != 0 || nextHop(routes, outside).IsValid() {
		t.Fatal("unrelated destination must not use ZeroTier")
	}
	if nextHop(nil, target).IsValid() {
		t.Fatal("pending controller authorization must not invent a next hop")
	}
}

func TestNetworkSelectionSeparatesBothFamilies(t *testing.T) {
	networks := []networkConfig{
		{1, []netip.Prefix{netip.MustParsePrefix("192.168.77.0/24"), netip.MustParsePrefix("fd00:1::/64")}},
		{2, []netip.Prefix{netip.MustParsePrefix("192.168.77.128/25"), netip.MustParsePrefix("fd00:2::/64")}},
	}
	for text, want := range map[string]uint64{
		"192.168.77.42": 1, "192.168.77.175": 2,
		"fd00:1::42": 1, "fd00:2::42": 2, "2001:db8::42": 0,
	} {
		if got := networkFor(networks, netip.MustParseAddr(text)); got != want {
			t.Fatalf("destination %s selected network %d, want %d", text, got, want)
		}
	}
	// Matching a more specific network is independent of its authorization state.
	// A destination owned by network 2 must never use network 1's less specific route.
	if got := networkFor(networks, netip.MustParseAddr("192.168.77.175")); got != 2 {
		t.Fatal("unavailable network must retain its reserved route")
	}
}

func TestControllerRoutesReplaceSeedsAndSurviveUnavailableNetwork(t *testing.T) {
	seed := netip.MustParsePrefix("203.0.114.0/24")
	seeds := []networkConfig{{id: 1, routes: []netip.Prefix{seed}}, {id: 2}}
	current := applyManagedRoutes(seeds, seeds, func(id uint64) ([]route, bool) {
		if id == 2 {
			return nil, false
		}
		var routes []route
		for _, cidr := range []string{
			"10.8.0.0/24", "fd00:8::/64", "10.8.0.0/24", "203.0.114.128/25",
			"0.0.0.0/0", "203.0.115.0/24", "172.19.0.0/30", "127.0.0.0/8", "fe80::/64",
		} {
			routes = append(routes, route{prefix: netip.MustParsePrefix(cidr)})
		}
		return routes, true
	})
	want := `["10.8.0.0/24","203.0.114.128/25","fd00:8::/64"]`
	if got := newRoutingTable(current).json; got != want {
		t.Fatalf("controller capture = %s, want %s", got, want)
	}
	if next := applyManagedRoutes(current, seeds, func(uint64) ([]route, bool) { return nil, false }); next != nil {
		t.Fatal("unavailable controller must retain the previously accepted prefixes")
	}
	next := applyManagedRoutes(current, seeds, func(uint64) ([]route, bool) { return nil, true })
	if got := newRoutingTable(next).json; got != `[]` {
		t.Fatalf("capture after explicit route withdrawal = %s, want []", got)
	}
}

func TestBroadManagedRoutesLeaveSyntheticAddressesForMihomo(t *testing.T) {
	seeds := []networkConfig{{id: 1}}
	networks := applyManagedRoutes(seeds, seeds, func(uint64) ([]route, bool) {
		return []route{
			{prefix: netip.MustParsePrefix("172.16.0.0/12")},
			{prefix: netip.MustParsePrefix("fc00::/7")},
			{prefix: netip.MustParsePrefix("172.19.0.2/32")},
			{prefix: netip.MustParsePrefix("fdfe:dcba:9876::2/128")},
		}, true
	})
	if got := newRoutingTable(networks).json; got != `["172.16.0.0/12","fc00::/7"]` {
		t.Fatalf("broad routes = %s", got)
	}
	for _, test := range []struct {
		addr    string
		claimed bool
	}{
		{"172.19.1.2", true}, {"fdfe:dcba:9877::2", true},
		{"172.19.0.2", false}, {"fdfe:dcba:9876::2", false},
	} {
		if _, claimed := lookupNetwork(networks, netip.MustParseAddr(test.addr)); claimed != test.claimed {
			t.Fatalf("claims %s = %t, want %t", test.addr, claimed, test.claimed)
		}
	}
}

func TestLegacyHostSeedsStayNarrowerThanManagedPublicRoutes(t *testing.T) {
	seeds := []networkConfig{{id: 1, routes: []netip.Prefix{
		netip.MustParsePrefix("203.0.114.7/32"), netip.MustParsePrefix("2001:db8::7/128"),
	}}}
	current := applyManagedRoutes(seeds, seeds, func(uint64) ([]route, bool) {
		return []route{
			{prefix: netip.MustParsePrefix("203.0.114.0/24")},
			{prefix: netip.MustParsePrefix("2001:db8::/64")},
		}, true
	})
	if current != nil {
		t.Fatalf("broader public routes changed the explicit host opt-ins: %s", newRoutingTable(current).json)
	}
}

func TestConflictingManagedRoutesStayCaptured(t *testing.T) {
	shared := netip.MustParsePrefix("10.8.0.0/24")
	specific := netip.MustParsePrefix("10.8.0.128/25")
	networks := []networkConfig{
		{id: 1, routes: []netip.Prefix{shared}},
		{id: 2, routes: []netip.Prefix{shared, specific}},
	}
	if id, claimed := lookupNetwork(networks, netip.MustParseAddr("10.8.0.42")); id != 0 || !claimed {
		t.Fatalf("conflicting destination selected network %d and claimed=%t", id, claimed)
	}
	if id, claimed := lookupNetwork(networks, netip.MustParseAddr("10.8.0.175")); id != 2 || !claimed {
		t.Fatalf("more specific route selected network %d and claimed=%t", id, claimed)
	}
	if id, claimed := lookupNetwork(networks, netip.MustParseAddr("10.9.0.1")); id != 0 || claimed {
		t.Fatalf("unrelated destination selected network %d and claimed=%t", id, claimed)
	}
}

func TestSourceAddressChoosesMatchingAssignedPrefix(t *testing.T) {
	addresses := []netip.Prefix{
		netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("fd00:100::1/64"),
		netip.MustParsePrefix("fd00:200::1/64"), netip.MustParsePrefix("192.168.77.12/24"),
	}
	for _, fixture := range [][3]string{
		{"fd00:200::42", "fd00:200::42", "fd00:200::1"},
		{"fd00:300::42", "fd00:200::42", "fd00:200::1"},
		{"fd00:300::42", "fe80::42", "fd00:100::1"},
		{"192.168.77.2", "192.168.77.2", "192.168.77.12"},
	} {
		dst, hop, want := netip.MustParseAddr(fixture[0]), netip.MustParseAddr(fixture[1]), netip.MustParseAddr(fixture[2])
		if got := sourceAddress(addresses, dst, hop); got != want {
			t.Fatalf("source for %s via %s was %s, want %s", dst, hop, got, want)
		}
	}
}

func ipv6PseudoHeader(packet []byte, offset int, protocol byte) []byte {
	header := append([]byte{}, packet[8:40]...)
	header = binary.BigEndian.AppendUint32(header, uint32(len(packet)-offset))
	header = append(header, 0, 0, 0, protocol)
	return append(header, packet[offset:]...)
}

func TestTranslateIPv6Checksums(t *testing.T) {
	for _, proto := range []byte{6, 17, 58} {
		for _, addressOffset := range []int{8, 24} {
			for _, header := range []byte{0, 44, 60} {
				packet := make([]byte, 73)
				packet[0], packet[6], packet[7], packet[40] = 0x60, header, 64, proto
				binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
				copy(packet[8:24], netip.MustParseAddr("fdfe:dcba:9876::1").AsSlice())
				copy(packet[24:40], netip.MustParseAddr("fd00:1::b").AsSlice())
				position := 64
				switch proto {
				case 17:
					position = 54
					binary.BigEndian.PutUint16(packet[52:54], uint16(len(packet)-48))
				case 58:
					position = 50
					packet[48] = 128
				}
				packet[len(packet)-1] = 0xab
				binary.BigEndian.PutUint16(packet[position:], checksum(ipv6PseudoHeader(packet, 48, proto)))
				newAddr := netip.MustParseAddr("fd00:1::a")
				if !translateIPv6(packet, addressOffset, newAddr) || netip.AddrFrom16([16]byte(packet[addressOffset:addressOffset+16])) != newAddr ||
					checksum(ipv6PseudoHeader(packet, 48, proto)) != 0 {
					t.Fatalf("bad IPv6 rewrite: header %d protocol %d address offset %d", header, proto, addressOffset)
				}
			}
		}
	}
}

func TestNeighborDiscoveryWireFormat(t *testing.T) {
	local, peer := netip.MustParseAddr("fd00:1::a"), netip.MustParseAddr("fd00:1::be:ef12")
	const localMAC, peerMAC = 0x021122334455, 0x025544332211
	group, mac := solicitedNode(peer)
	if group.String() != "ff02::1:ffbe:ef12" || mac != 0x3333ffbeef12 {
		t.Fatalf("wrong solicited-node mapping: %s, %x", group, mac)
	}
	ns := neighborMessage(neighborSolicitation, local, group, peer, localMAC)
	na := neighborMessage(neighborAdvertisement, peer, local, peer, peerMAC)
	for _, packet := range [][]byte{ns, na} {
		if packet[7] != 255 || checksum(ipv6PseudoHeader(packet, 40, 58)) != 0 {
			t.Fatal("invalid NDP header or checksum")
		}
	}
	if target, option := parseNeighbor(ns, localMAC); target != peer || !option {
		t.Fatal("valid solicitation was rejected")
	}
	if target, option := parseNeighbor(na, peerMAC); target != peer || !option || na[44]&0x40 == 0 {
		t.Fatal("valid solicited advertisement was rejected")
	}
	if target, _ := parseNeighbor(na, localMAC); target.IsValid() {
		t.Fatal("advertisement with mismatched Ethernet and NDP source was accepted")
	}
}
