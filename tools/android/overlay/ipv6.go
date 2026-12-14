package ztbridge

import (
	"encoding/binary"
	"net/netip"
)

const (
	icmpv6                = 58
	neighborSolicitation  = 135
	neighborAdvertisement = 136
)

func ipv6(packet []byte) []byte {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil
	}
	length := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if length > len(packet) {
		return nil
	}
	return packet[:length]
}

func translateIPv6(packet []byte, offset int, addr netip.Addr) bool {
	packet = ipv6(packet)
	if packet == nil || !addr.Is6() {
		return false
	}
	protocol, index := packet[6], 40
	for protocol == 0 || protocol == 60 || protocol == 44 {
		if len(packet)-index < 8 {
			return false
		}
		next := packet[index]
		if protocol == 44 {
			if binary.BigEndian.Uint16(packet[index+2:index+4])&0xfff8 != 0 {
				copy(packet[offset:offset+16], addr.AsSlice())
				return true
			}
			index += 8
		} else {
			index += 8 * (1 + int(packet[index+1]))
		}
		protocol = next
	}
	var checksumOffset int
	switch protocol {
	case 6:
		checksumOffset = index + 16
	case 17:
		checksumOffset = index + 6
	case icmpv6:
		if len(packet)-index < 8 || (packet[index] != 128 && packet[index] != 129) {
			return false
		}
		checksumOffset = index + 2
	default:
		return false
	}
	if len(packet) < checksumOffset+2 {
		return false
	}
	old := binary.BigEndian.Uint16(packet[checksumOffset:])
	if protocol == 17 && old == 0 {
		return false
	}
	previous := packet[offset : offset+16]
	next := addr.As16()
	updated := rewriteChecksum(old, previous, next[:])
	if protocol == 17 && updated == 0 {
		updated = 0xffff
	}
	binary.BigEndian.PutUint16(packet[checksumOffset:], updated)
	copy(previous, next[:])
	return true
}

func solicitedNode(target netip.Addr) (netip.Addr, uint64) {
	ip := target.As16()
	group := [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, ip[13], ip[14], ip[15]}
	mac := uint64(0x3333ff000000) | uint64(ip[13])<<16 | uint64(ip[14])<<8 | uint64(ip[15])
	return netip.AddrFrom16(group), mac
}

func icmp6Checksum(packet []byte) uint16 {
	var sum uint32
	for _, part := range [][]byte{packet[8:40], packet[40:]} {
		for len(part) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(part))
			part = part[2:]
		}
		if len(part) != 0 {
			sum += uint32(part[0]) << 8
		}
	}
	sum += uint32(len(packet)-40) + icmpv6
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func neighborMessage(kind byte, src, dst, target netip.Addr, mac uint64) []byte {
	packet := make([]byte, 72)
	packet[0], packet[5], packet[6], packet[7] = 0x60, 32, icmpv6, 255
	copy(packet[8:24], src.AsSlice())
	copy(packet[24:40], dst.AsSlice())
	packet[40] = kind
	packet[64], packet[65] = 1, 1
	if kind == neighborAdvertisement {
		packet[44], packet[64] = 0x20, 2
		if !dst.IsMulticast() {
			packet[44] |= 0x40
		}
	}
	copy(packet[48:64], target.AsSlice())
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], mac)
	copy(packet[66:], encoded[2:])
	binary.BigEndian.PutUint16(packet[42:44], icmp6Checksum(packet))
	return packet
}

func parseNeighbor(packet []byte, frameMAC uint64) (netip.Addr, bool) {
	if len(packet) < 64 || packet[6] != icmpv6 || packet[7] != 255 || packet[41] != 0 || icmp6Checksum(packet) != 0 {
		return netip.Addr{}, false
	}
	target := netip.AddrFrom16([16]byte(packet[48:64]))
	if target.IsMulticast() || target.IsUnspecified() {
		return netip.Addr{}, false
	}
	want := byte(1)
	if packet[40] == neighborAdvertisement {
		want = 2
	}
	found := false
	for options := packet[64:]; len(options) > 0; {
		if len(options) < 2 || options[1] == 0 || int(options[1])*8 > len(options) {
			return netip.Addr{}, false
		}
		if options[0] == want {
			var mac [8]byte
			copy(mac[2:], options[2:8])
			if options[1] != 1 || found || binary.BigEndian.Uint64(mac[:]) != frameMAC {
				return netip.Addr{}, false
			}
			found = true
		}
		options = options[int(options[1])*8:]
	}
	return target, found
}
