package ztbridge

import (
	"encoding/binary"
	"net/netip"
)

type route struct {
	prefix netip.Prefix
	via    netip.Addr
}

type networkConfig struct {
	id     uint64
	routes []netip.Prefix
}

func networkFor(networks []networkConfig, addr netip.Addr) uint64 {
	id, _ := lookupNetwork(networks, addr)
	return id
}

// A known destination with conflicting owners stays in the overlay instead
// of falling through to the proxy or using an arbitrary owner's network.
func lookupNetwork(networks []networkConfig, addr netip.Addr) (uint64, bool) {
	if isTunAddress(addr) {
		return 0, false
	}
	best := -1
	var selected uint64
	for _, network := range networks {
		for _, prefix := range network.routes {
			if !prefix.Contains(addr) {
				continue
			}
			if prefix.Bits() > best {
				best, selected = prefix.Bits(), network.id
			} else if prefix.Bits() == best && selected != network.id {
				selected = 0
			}
		}
	}
	return selected, best >= 0
}

func nextHop(routes []route, dst netip.Addr) netip.Addr {
	best := -1
	var hop netip.Addr
	for _, r := range routes {
		if r.prefix.Bits() > best && r.prefix.Contains(dst) {
			best = r.prefix.Bits()
			hop = dst
			if r.via.IsValid() && !r.via.IsUnspecified() {
				hop = r.via
			}
		}
	}
	return hop
}

func sourceAddress(addresses []netip.Prefix, destination, hop netip.Addr) netip.Addr {
	var selected netip.Addr
	best := -1
	for _, local := range addresses {
		if local.Addr().BitLen() != destination.BitLen() || local.Addr().IsLinkLocalUnicast() != destination.IsLinkLocalUnicast() {
			continue
		}
		if !selected.IsValid() {
			selected = local.Addr()
		}
		if local.Bits() > best && (local.Contains(hop) || local.Contains(destination)) {
			best, selected = local.Bits(), local.Addr()
		}
	}
	return selected
}

func ipAddresses(packet []byte) ([]byte, netip.Addr, netip.Addr) {
	if data, _, ok := ipv4(packet); ok {
		return data, netip.AddrFrom4([4]byte(data[12:16])), netip.AddrFrom4([4]byte(data[16:20]))
	}
	if data := ipv6(packet); data != nil {
		return data, netip.AddrFrom16([16]byte(data[8:24])), netip.AddrFrom16([16]byte(data[24:40]))
	}
	return nil, netip.Addr{}, netip.Addr{}
}

func ipv4(packet []byte) ([]byte, int, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return nil, 0, false
	}
	header := int(packet[0]&15) * 4
	length := int(binary.BigEndian.Uint16(packet[2:4]))
	if header < 20 || length < header || length > len(packet) {
		return nil, 0, false
	}
	return packet[:length], header, true
}

func rewriteChecksum(checksum uint16, previous, address []byte) uint16 {
	sum := uint32(^checksum)
	for offset := 0; offset < len(previous); offset += 2 {
		sum += uint32(^binary.BigEndian.Uint16(previous[offset:]))
		sum += uint32(binary.BigEndian.Uint16(address[offset:]))
	}
	sum = (sum & 0xffff) + (sum >> 16)
	return ^uint16((sum & 0xffff) + (sum >> 16))
}

func translateIP(packet []byte, source bool, addr netip.Addr) bool {
	if addr.Is4() {
		offset := 16
		if source {
			offset = 12
		}
		return translateIPv4(packet, offset, addr)
	}
	offset := 24
	if source {
		offset = 8
	}
	return translateIPv6(packet, offset, addr)
}

func translateIPv4(packet []byte, offset int, address netip.Addr) bool {
	packet, header, ok := ipv4(packet)
	if !ok {
		return false
	}
	previous := packet[offset : offset+4]
	next := address.As4()
	fragmentOffset := binary.BigEndian.Uint16(packet[6:8]) & 0x1fff
	if fragmentOffset == 0 {
		switch packet[9] {
		case 1:
			// Echo has no pseudo-header. ICMP errors quote a separate packet.
			if len(packet) < header+8 || (packet[header] != 0 && packet[header] != 8) {
				return false
			}
		case 6, 17:
			checksumOffset := header + 16
			if packet[9] == 17 {
				checksumOffset = header + 6
			}
			if len(packet) < checksumOffset+2 {
				return false
			}
			old := binary.BigEndian.Uint16(packet[checksumOffset:])
			if packet[9] != 17 || old != 0 {
				updated := rewriteChecksum(old, previous, next[:])
				if packet[9] == 17 && updated == 0 {
					updated = 0xffff
				}
				binary.BigEndian.PutUint16(packet[checksumOffset:], updated)
			}
		default:
			return false
		}
	} else if packet[9] != 6 && packet[9] != 17 && packet[9] != 1 {
		return false
	}
	checksum := rewriteChecksum(binary.BigEndian.Uint16(packet[10:12]), previous, next[:])
	binary.BigEndian.PutUint16(packet[10:12], checksum)
	copy(previous, next[:])
	return true
}
