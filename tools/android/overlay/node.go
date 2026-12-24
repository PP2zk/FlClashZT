//go:build android && cgo

package ztbridge

/*
#cgo CXXFLAGS: -std=c++17 -I${SRCDIR}/include
#cgo LDFLAGS: ${SRCDIR}/lib/libzerotiercore.a -lc++_static -lc++abi -llog -landroid
#include <android/multinetwork.h>
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"github.com/metacubex/mihomo/log"
)

type node struct {
	publicRecovery
	wireEvents  [32]C.ZtRecovery
	inbound     netip.AddrPort
	inboundAt   int64
	core        *C.ZtBridge
	sockets     []*net.UDPConn
	ports       udpPorts
	recheck     portRecheck
	revision    C.uint64_t
	networks    map[uint64]*link
	frameBuffer [10000]byte
}

type tunAddresses struct{ ipv4, ipv6 netip.Addr }

func (r tunAddresses) address(v4 bool) netip.Addr {
	if v4 {
		return r.ipv4
	}
	return r.ipv6
}

func bindNetwork(sockets []*net.UDPConn, handle uint64) error {
	for _, socket := range sockets {
		raw, err := socket.SyscallConn()
		if err != nil {
			return err
		}
		var failure error
		if err = raw.Control(func(fd uintptr) {
			if rc, e := C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd)); rc != 0 {
				failure = fmt.Errorf("physical network binding failed: %v", e)
			}
		}); err != nil {
			return err
		}
		if failure != nil {
			return failure
		}
	}
	return nil
}

func (n *node) endpoint(d destination, mac uint64, a netip.AddrPort, at int64, probe int) probeResult {
	ip := a.Addr().AsSlice()
	return probeResult(C.zt_public_endpoint(n.core, C.uint64_t(d.network), C.uint64_t(mac), C.int64_t(at), (*C.uint8_t)(&ip[0]), C.uint(len(ip)), C.uint16_t(a.Port()), C.int(probe)))
}

func (n *node) offer(network, mac uint64, trace uint32, now time.Time, family int) netip.AddrPort {
	var ip [16]byte
	port := C.zt_offer(n.core, C.uint64_t(network), C.uint64_t(mac), C.uint(trace), clock(now), C.int(family), (*C.uint8_t)(&ip[0]))
	if port == 0 {
		return netip.AddrPort{}
	}
	addr, _ := netip.AddrFromSlice(ip[:4+family*12])
	return netip.AddrPortFrom(addr, uint16(port))
}

func (n *node) collectRecovery() {
	if len(n.tracking) == 0 {
		return
	}
	count := C.zt_read_recovery(n.core, &n.wireEvents[0])
	for _, e := range n.wireEvents[:count] {
		n.watch.journal.wire(int64(e.at), uint32(e.trace), uint64(e.packet), int(e.kind), int(e.family), int(e.route), int(e.upstream), int(e.result))
	}
}

func (n *node) recoverPeer(now time.Time, d destination, l *link, known uint64) {
	n.publicRecovery.recoverPeer(now, d, l, known, func(mac uint64, trace uint32) {
		C.zt_watch_peer(n.core, C.uint64_t(d.network), C.uint64_t(mac), C.uint(trace), clock(now))
	}, func(mac uint64, a netip.AddrPort) probeResult { return n.endpoint(d, mac, a, now.UnixMilli(), 1) })
}

func (n *node) observed(now time.Time, d destination, mac uint64) {
	verified := func() bool { return n.endpoint(d, mac, n.inbound, n.inboundAt, 0) == probeSent }
	if old := n.tracking[d]; old != 0 {
		if p, active := n.watch.pending[d]; active && n.public != nil && old == mac && publicAddress(n.inbound) && verified() {
			i := 0
			if n.inbound.Addr().Is6() {
				i = 1
			}
			var hist netip.AddrPort
			if r := n.public.paths[d]; r.MAC == mac && r.fresh(now, i) {
				hist = r.Endpoints[i]
			}
			n.recordProbe(p.trace, i, "direct", "verified", n.inbound, hist, n.offer(d.network, mac, p.trace, now, i))
		}
		C.zt_watch_peer(n.core, C.uint64_t(d.network), C.uint64_t(old), 0, clock(now))
		delete(n.tracking, d)
	}
	if n.public != nil && n.inbound.IsValid() {
		n.public.remember(now, d, n.networks[d.network], mac, n.inbound, verified)
	}
	n.complete(now, d, mac, func() inspection {
		rx := int64(C.zt_peer_last_rx(n.core, C.uint64_t(d.network), C.uint64_t(mac)))
		path, _ := receivedPath(now.UnixMilli(), rx, 0)
		switch path {
		case "DIRECT":
			return viaDirect
		case "RELAY":
			return viaRelay
		}
		return 0
	})
}

func (n *node) stalled(now time.Time) bool {
	return n.watch.check(now, func(d destination, since time.Time, stale bool) inspection {
		l := n.networks[d.network]
		if l == nil || !l.ready {
			return inspectFailed
		}
		var retire C.int
		if stale {
			retire = 1
		}
		result := l.inspect(now, d.hop, func(mac uint64) inspection {
			return inspection(C.zt_check_paths(n.core, C.uint64_t(d.network), C.uint64_t(mac), clock(now), clock(since), retire))
		})
		if result&(targetHeard|inspectFailed|missingNeighbor|invalidNeighbor) == 0 {
			n.recoverPeer(now, d, l, l.neighbors[d.hop].mac)
		}
		return result
	})
}

func protectUDP(network, host string, port uint16, protect func(int) bool) (*net.UDPConn, int, error) {
	fd := -1
	config := net.ListenConfig{Control: func(_, _ string, socket syscall.RawConn) error {
		if err := socket.Control(func(value uintptr) {
			if protect(int(value)) {
				fd = int(value)
			}
		}); err != nil {
			return err
		}
		if fd < 0 {
			return errors.New("Android rejected socket protection")
		}
		return nil
	}}
	endpoint := net.JoinHostPort(host, strconv.Itoa(int(port)))
	conn, err := config.ListenPacket(context.Background(), network, endpoint)
	if port != 0 && errors.Is(err, syscall.EADDRINUSE) {
		fd = -1
		conn, err = config.ListenPacket(context.Background(), network, net.JoinHostPort(host, "0"))
	}
	if err != nil {
		return nil, -1, err
	}
	return conn.(*net.UDPConn), fd, nil
}

type knownPaths struct{ ptr *C.ZtKnownPaths }

func newKnownPaths() knownPaths { return knownPaths{C.zt_open_known_paths()} }
func (paths knownPaths) close() { C.zt_close_known_paths(paths.ptr) }

type nodeSockets struct {
	connections     []*net.UDPConn
	fd4, fd6        int
	previous, ports udpPorts
}

func openNodeSockets(protect func(int) bool, ports udpPorts) (nodeSockets, error) {
	self4, fd4, err4 := protectUDP("udp4", "0.0.0.0", ports.v4, protect)
	self6, fd6, err6 := protectUDP("udp6", "::", ports.v6, protect)
	if err4 != nil && err6 != nil {
		return nodeSockets{}, fmt.Errorf("no protected ZeroTier UDP socket: IPv4: %v, IPv6: %v", err4, err6)
	}
	sockets := nodeSockets{fd4: fd4, fd6: fd6, previous: ports, ports: ports}
	if self4 != nil {
		sockets.connections = append(sockets.connections, self4)
		sockets.ports.v4 = self4.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}
	if self6 != nil {
		sockets.connections = append(sockets.connections, self6)
		sockets.ports.v6 = self6.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}
	return sockets, nil
}

// start consumes the prepared sockets and closes them if node creation fails.
func (s nodeSockets) start(home string, paths knownPaths, networks []networkConfig) (*node, error) {
	n := &node{sockets: s.connections, ports: s.ports, networks: make(map[uint64]*link, len(networks))}
	state := filepath.Join(home, "embedded-zerotier")
	if err := os.MkdirAll(state, 0700); err != nil {
		n.closeSockets()
		return nil, err
	}
	path := C.CString(state)
	defer C.free(unsafe.Pointer(path))
	n.offers = n.offer
	n.core = C.zt_open(path, C.int(s.fd4), C.int(s.fd6), clock(time.Now()), paths.ptr)
	if n.core == nil {
		n.closeSockets()
		return nil, errors.New("ZeroTier node failed to initialize or persist its identity")
	}
	for _, network := range networks {
		if C.zt_join(n.core, C.uint64_t(network.id)) == 0 {
			n.closeCore()
			n.closeSockets()
			return nil, fmt.Errorf("could not join ZeroTier network %016x", network.id)
		}
		n.networks[network.id] = &link{neighbors: make(map[netip.Addr]neighbor), waiting: make(neighborQueue)}
		log.Infoln("ZeroTier node %010x joining %016x", uint64(C.zt_address(n.core)), network.id)
	}
	C.zt_load_paths(n.core)
	if s.ports != s.previous {
		n.recheck.pending = true
		if err := s.ports.save(home); err != nil {
			log.Warnln("ZeroTier could not remember local UDP ports: %v", err)
		}
	}
	return n, nil
}

func (n *node) closeSockets() {
	for _, socket := range n.sockets {
		_ = socket.Close()
	}
}

func (n *node) recheckPaths(now time.Time) {
	if n.recheck.ready(now) {
		C.zt_probe_known_paths(n.core, clock(now))
	}
}

func (n *node) refreshPaths() {
	C.zt_refresh_paths(n.core)
	for d, mac := range n.tracking {
		if _, ok := n.watch.pending[d]; !ok {
			C.zt_watch_peer(n.core, C.uint64_t(d.network), C.uint64_t(mac), 0, 0)
			delete(n.tracking, d)
		}
	}
}
func (n *node) closeCore()         { C.zt_close(n.core) }
func (n *node) tick(now time.Time) { C.zt_tick(n.core, clock(now)) }
func (n *node) deadline() int64    { return int64(C.zt_deadline(n.core)) }
func (n *node) faulted() bool      { return C.zt_fault(n.core) != 0 }

func (n *node) setLocalAddresses(addresses []netip.Prefix) {
	C.zt_clear_local_addresses(n.core)
	registered := 0
	for _, prefix := range addresses {
		addr := prefix.Addr()
		family := 6
		if addr.Is4() {
			family = 4
		}
		raw := addr.AsSlice()
		registered += int(C.zt_add_local_address(n.core, (*C.uint8_t)(unsafe.Pointer(&raw[0])), C.int(family), C.uint(prefix.Bits())))
	}
	if registered != 0 {
		now := time.Now()
		C.zt_probe_known_paths(n.core, clock(now))
		n.recheck.registered(now)
	}
	log.Infoln("ZeroTier registered %d physical UDP endpoints", registered)
}

func clock(now time.Time) C.int64_t { return C.int64_t(now.UnixMilli()) }

func (n *node) wire(now time.Time, pkt datagram) {
	n.inbound, n.inboundAt = pkt.peer, now.UnixMilli()
	peer := pkt.peer.Addr()
	scope := 0
	if zone := peer.Zone(); zone != "" {
		iface, err := net.InterfaceByName(zone)
		if err == nil {
			scope = iface.Index
		}
	}
	family := 6
	if peer.Is4() {
		family = 4
	}
	addr := peer.AsSlice()
	C.zt_receive(n.core, clock(now), (*C.uint8_t)(unsafe.Pointer(&addr[0])), C.int(family),
		C.uint16_t(pkt.peer.Port()), C.uint32_t(scope), unsafe.Pointer(&pkt.body[0]), C.size_t(len(pkt.body)))
}

func bridgeAddr(ip C.ZtIP) netip.Addr {
	switch ip.family {
	case 4:
		return netip.AddrFrom4([4]byte{byte(ip.bytes[0]), byte(ip.bytes[1]), byte(ip.bytes[2]), byte(ip.bytes[3])})
	case 6:
		var result [16]byte
		for i, value := range ip.bytes {
			result[i] = byte(value)
		}
		return netip.AddrFrom16(result)
	default:
		return netip.Addr{}
	}
}

type multicastGroup struct {
	mac uint64
	adi uint32
}

func groupsFor(addresses []netip.Prefix) map[multicastGroup]struct{} {
	groups := make(map[multicastGroup]struct{}, len(addresses))
	for _, local := range addresses {
		addr := local.Addr()
		if addr.Is4() {
			groups[multicastGroup{broadcastMAC, binary.BigEndian.Uint32(addr.AsSlice())}] = struct{}{}
		} else {
			_, mac := solicitedNode(addr)
			groups[multicastGroup{mac: mac}] = struct{}{}
		}
	}
	return groups
}

func (n *node) configure() bool {
	revision := C.zt_revision(n.core)
	if revision == n.revision {
		return false
	}
	n.revision = revision
	for id, current := range n.networks {
		var assigned [C.ZT_BRIDGE_MAX_ADDRS]C.ZtIP
		var addressCount C.int
		var mac C.uint64_t
		var mtu C.int
		var raw [C.ZT_BRIDGE_MAX_ROUTES]C.ZtRoute
		count := int(C.zt_network_config(n.core, C.uint64_t(id), &assigned[0], &addressCount, &mac, &mtu, &raw[0]))
		ready := count >= 0
		var addresses []netip.Prefix
		for _, ip := range assigned[:int(addressCount)] {
			addr := bridgeAddr(ip)
			if addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast() {
				addresses = append(addresses, netip.PrefixFrom(addr, int(ip.bits)))
			}
		}
		var routes []route
		if count > 0 {
			for _, r := range raw[:count] {
				prefix := netip.PrefixFrom(bridgeAddr(r.target), int(r.target.bits)).Masked()
				routes = append(routes, route{prefix, bridgeAddr(r.via)})
			}
		}
		if current.ready == ready && slices.Equal(current.addresses, addresses) && current.mac == uint64(mac) && current.mtu == int(mtu) && slices.Equal(current.routes, routes) {
			continue
		}
		previous, next := groupsFor(current.addresses), groupsFor(addresses)
		for group := range previous {
			if _, exists := next[group]; !exists {
				C.zt_subscribe(n.core, C.uint64_t(id), C.uint64_t(group.mac), C.uint32_t(group.adi), 0)
			}
		}
		for group := range next {
			if _, exists := previous[group]; !exists {
				C.zt_subscribe(n.core, C.uint64_t(id), C.uint64_t(group.mac), C.uint32_t(group.adi), 1)
			}
		}
		current.addresses, current.mac, current.mtu, current.routes, current.ready = addresses, uint64(mac), int(mtu), routes, ready
		for d := range n.watch.pending {
			if d.network == id {
				delete(n.watch.pending, d)
			}
		}
		for d := range n.watch.observations {
			if d.network == id {
				delete(n.watch.observations, d)
			}
		}
		clear(current.neighbors)
		clear(current.waiting)
		log.Infoln("ZeroTier network %016x: addresses %v, %d routes", id, addresses, len(routes))
	}
	return true
}

func (n *node) managedRoutes(id uint64) ([]route, bool) {
	return n.networks[id].routes, n.networks[id].ready
}

func (n *node) send(now time.Time, network, mac uint64, kind C.uint, packet []byte) {
	C.zt_send_frame(n.core, clock(now), C.uint64_t(network), C.uint64_t(mac), kind, unsafe.Pointer(&packet[0]), C.size_t(len(packet)))
}

func ethertype(addr netip.Addr) C.uint {
	if addr.Is4() {
		return ipv4Type
	}
	return ipv6Type
}

func (n *node) push(now time.Time, packet []byte, tun tunAddresses, networks []networkConfig) {
	packet, src, dst := ipAddresses(packet)
	id := networkFor(networks, dst)
	l := n.networks[id]
	if l == nil || len(packet) > l.mtu || src != tun.address(dst.Is4()) {
		return
	}
	hop := nextHop(l.routes, dst)
	local := sourceAddress(l.addresses, dst, hop)
	if !local.IsValid() || !hop.IsValid() || !translateIP(packet, true, local) {
		return
	}
	n.watch.sent(now, destination{id, hop})
	if known := l.neighbors[hop]; known.expires.After(now) {
		n.send(now, id, known.mac, ethertype(dst), packet)
		return
	}
	if l.waiting.enqueue(now, hop, local, packet) {
		n.resolve(now, id, l, local, hop)
	}
}

func (n *node) retryNeighbors(now time.Time) {
	for id, l := range n.networks {
		if l.ready && len(l.waiting) > 0 {
			l.waiting.retry(now, func(local, hop netip.Addr) {
				n.resolve(now, id, l, local, hop)
			})
		}
	}
}

func (n *node) hintState(id, mac, token uint64) hintState {
	return hintState(C.zt_hint_state(n.core, C.uint64_t(id), C.uint64_t(mac), C.uint64_t(token)))
}

func (n *node) resolve(now time.Time, id uint64, l *link, local, hop netip.Addr) {
	kind := C.uint(ipv6Type)
	if hop.Is4() {
		kind = arpType
	}
	n.recoverPeer(now, destination{id, hop}, l, 0)
	l.resolve(now, id, n.history, local, hop, hintIO{
		send: func(mac uint64, data []byte, token uint64) {
			if token == 0 {
				n.send(now, id, mac, kind, data)
				return
			}
			C.zt_send_hint(n.core, clock(now), C.uint64_t(id), C.uint64_t(mac), kind, unsafe.Pointer(&data[0]), C.size_t(len(data)), C.uint64_t(token))
		},
		read: func(mac, token uint64) hintState { return n.hintState(id, mac, token) },
		note: func(event string, r hintRetry) { n.watch.hint(destination{id, hop}, event, r) },
	})
}

func (n *node) learn(now time.Time, id uint64, l *link, peer netip.Addr, source uint64) {
	old := n.history[id][peer]
	if packet := l.confirm(now, id, n.history, peer, source); packet != nil {
		d := destination{id, peer}
		if n.public != nil {
			n.public.invalidate(d, source)
		}
		if old.retry.token != 0 && old.retry.observe(now, n.hintState(id, old.mac, old.retry.token)) {
			n.watch.hint(d, "hint_state", old.retry)
		}
		n.watch.confirmed(d, now)
		n.send(now, id, source, ethertype(peer), packet)
	}
}

func (n *node) receiveARP(now time.Time, id uint64, l *link, frame []byte, source uint64) {
	if len(frame) < 28 || string(frame[:6]) != "\x00\x01\x08\x00\x06\x04" {
		return
	}
	local := netip.AddrFrom4([4]byte(frame[24:28]))
	if !l.owns(local) {
		return
	}
	var mac [8]byte
	copy(mac[2:], frame[8:14])
	if source == 0 || source == broadcastMAC || binary.BigEndian.Uint64(mac[:]) != source {
		return
	}
	peer := netip.AddrFrom4([4]byte(frame[14:18]))
	op := binary.BigEndian.Uint16(frame[6:8])
	if op == 1 {
		n.send(now, id, source, arpType, l.arp(local, source, peer, 2))
	}
	if op == 1 || op == 2 {
		n.learn(now, id, l, peer, source)
	}
}

func (n *node) receiveNeighbor(now time.Time, id uint64, l *link, packet []byte, src, dst netip.Addr, mac uint64) {
	if src.IsMulticast() || mac == 0 || mac&0x010000000000 != 0 {
		return
	}
	target, option := parseNeighbor(packet, mac)
	if !target.IsValid() {
		return
	}
	switch packet[40] {
	case neighborSolicitation:
		group, _ := solicitedNode(target)
		if !l.owns(target) || (dst != group && dst != target) {
			return
		}
		if src.IsUnspecified() {
			if dst == group && !option {
				allNodes := netip.MustParseAddr("ff02::1")
				n.send(now, id, 0x333300000001, ipv6Type, neighborMessage(neighborAdvertisement, target, allNodes, target, l.mac))
			}
			return
		}
		n.send(now, id, mac, ipv6Type, neighborMessage(neighborAdvertisement, target, src, target, l.mac))
		if option {
			n.learn(now, id, l, src, mac)
		}
	case neighborAdvertisement:
		if !src.IsUnspecified() && l.owns(dst) && packet[44]&0x40 != 0 && option {
			n.learn(now, id, l, target, mac)
		}
	}
}

func (n *node) drain(now time.Time, tun tunAddresses, networks []networkConfig, write func([]byte)) {
	n.collectRecovery()
	defer func() { n.inbound = netip.AddrPort{} }()
	var network, source C.uint64_t
	var kind C.uint
	buf := n.frameBuffer[:]
	for {
		length := int(C.zt_pop_frame(n.core, &network, &source, &kind, unsafe.Pointer(&buf[0]), C.size_t(len(buf))))
		if length <= 0 {
			return
		}
		id := uint64(network)
		l := n.networks[id]
		if l == nil {
			continue
		}
		frame := buf[:length]
		if kind == arpType {
			n.receiveARP(now, id, l, frame, uint64(source))
			continue
		}
		packet, src, dst := ipAddresses(frame)
		if packet == nil || kind != ethertype(dst) {
			continue
		}
		if kind == ipv6Type && len(packet) >= 64 && packet[6] == icmpv6 &&
			(packet[40] == neighborSolicitation || packet[40] == neighborAdvertisement) {
			n.receiveNeighbor(now, id, l, packet, src, dst, uint64(source))
			continue
		}
		if networkFor(networks, src) == id && dst == sourceAddress(l.addresses, src, nextHop(l.routes, src)) &&
			translateIP(packet, false, tun.address(dst.Is4())) {
			n.observed(now, destination{id, nextHop(l.routes, src)}, uint64(source))
			write(packet)
		}
	}
}
