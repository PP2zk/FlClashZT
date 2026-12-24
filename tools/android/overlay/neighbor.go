package ztbridge

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

const (
	arpType      = 0x0806
	ipv4Type     = 0x0800
	ipv6Type     = 0x86dd
	broadcastMAC = 0xffffffffffff
)

type link struct {
	addresses []netip.Prefix
	routes    []route
	mac       uint64
	mtu       int
	ready     bool
	neighbors map[netip.Addr]neighbor
	waiting   neighborQueue
}

func (l *link) owns(addr netip.Addr) bool {
	return slices.ContainsFunc(l.addresses, func(p netip.Prefix) bool { return p.Addr() == addr })
}

func (l *link) arp(localIP netip.Addr, targetMAC uint64, targetIP netip.Addr, opcode uint16) []byte {
	packet := make([]byte, 28)
	copy(packet, []byte{0, 1, 8, 0, 6, 4})
	binary.BigEndian.PutUint16(packet[6:], opcode)
	selfMAC := binary.BigEndian.AppendUint64(nil, l.mac)
	otherMAC := binary.BigEndian.AppendUint64(nil, targetMAC)
	copy(packet[8:14], selfMAC[2:])
	copy(packet[14:18], localIP.AsSlice())
	copy(packet[18:24], otherMAC[2:])
	copy(packet[24:28], targetIP.AsSlice())
	return packet
}

// A canonical ZeroTier unicast MAC has the same network-derived first
// octet as our SDK-assigned MAC. Bridged addresses use normal discovery.
func (l *link) canonical(mac uint64) bool {
	return mac != 0 && l.mac != 0 && mac != l.mac && mac>>40 == l.mac>>40 && mac&0x010000000000 == 0
}

func (l *link) inspect(now time.Time, hop netip.Addr, check func(uint64) inspection) inspection {
	entry := l.neighbors[hop]
	if !entry.expires.After(now) || entry.mac == 0 {
		return check(0) | missingNeighbor
	}
	if !l.canonical(entry.mac) {
		return check(0) | invalidNeighbor
	}
	return check(entry.mac)
}

// Always keep normal discovery. An old owner receives only a solicitation,
// never a queued IP packet. The bounded retry budget survives socket recreation.
func (l *link) resolve(now time.Time, id uint64, history addressHistory, local, hop netip.Addr, io hintIO) bool {
	if hop.Is4() {
		io.send(broadcastMAC, l.arp(local, 0, hop, 1), 0)
	} else {
		group, mac := solicitedNode(hop)
		io.send(mac, neighborMessage(neighborSolicitation, local, group, hop, l.mac), 0)
	}
	h, ok := history[id][hop]
	if !ok || !l.ready || h.localMAC != l.mac ||
		h.local != local || !l.owns(local) || l.owns(hop) || !l.canonical(h.mac) ||
		(!hop.IsGlobalUnicast() && !hop.IsLinkLocalUnicast()) || hop.BitLen() != local.BitLen() {
		return false
	}
	r := &h.retry
	if r.token != 0 && (h.expires.After(now) || (r.state&hintTracked != 0 && r.state&(hintRxDirect|hintRxRelay) == 0)) && r.observe(now, io.read(h.mac, r.token)) {
		io.note("hint_state", *r)
	}
	// Expiry ends permission to send, not observation of an outstanding
	// submission on this node. Never re-arm or extend the original minute.
	if !h.expires.After(now) || !r.due(now) {
		history[id][hop] = h
		return false
	}
	r.start(now)
	if hop.Is4() {
		io.send(h.mac, l.arp(local, h.mac, hop, 1), r.token)
	} else {
		io.send(h.mac, neighborMessage(neighborSolicitation, local, hop, hop, l.mac), r.token)
	}
	r.state = io.read(h.mac, r.token)
	history[id][hop] = h
	io.note("neighbor_hint", *r)
	return true
}

// Only a current resolution can release a packet. A fresh response from a
// different owner takes precedence over any previous address association.
func (l *link) confirm(now time.Time, id uint64, history addressHistory, peer netip.Addr, source uint64) []byte {
	waiting, exists := l.waiting[peer]
	if !exists || source == 0 || source == l.mac || source&0x010000000000 != 0 {
		return nil
	}
	delete(l.waiting, peer)
	if now.Sub(waiting.requested) >= neighborLifetime || !l.owns(waiting.local) {
		return nil
	}
	if len(l.neighbors) >= 256 {
		clear(l.neighbors)
	}
	current := neighbor{source, now.Add(time.Minute)}
	l.neighbors[peer] = current
	history.remember(id, peer, historicalNeighbor{neighbor: current, local: waiting.local, localMAC: l.mac})
	return waiting.packet
}
