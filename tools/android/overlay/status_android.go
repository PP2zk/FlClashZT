//go:build android && cgo

package ztbridge

/*
#include <stdbool.h>
#include "bridge.h"
#include "include/ZeroTierOne.h"
*/
import "C"

import (
	"fmt"
	"slices"
	"time"
)

func networkLabel(code C.int) string {
	switch code {
	case C.ZT_NETWORK_STATUS_REQUESTING_CONFIGURATION:
		return "REQUESTING_CONFIGURATION"
	case C.ZT_NETWORK_STATUS_OK:
		return "OK"
	case C.ZT_NETWORK_STATUS_ACCESS_DENIED:
		return "ACCESS_DENIED"
	case C.ZT_NETWORK_STATUS_NOT_FOUND:
		return "NOT_FOUND"
	case C.ZT_NETWORK_STATUS_PORT_ERROR:
		return "PORT_ERROR"
	case C.ZT_NETWORK_STATUS_CLIENT_TOO_OLD:
		return "CLIENT_TOO_OLD"
	case C.ZT_NETWORK_STATUS_AUTHENTICATION_REQUIRED:
		return "AUTHENTICATION_REQUIRED"
	}
	return "UNKNOWN"
}

func peerRole(role C.int) string {
	switch role {
	case C.ZT_PEER_ROLE_LEAF:
		return "LEAF"
	case C.ZT_PEER_ROLE_MOON:
		return "MOON"
	case C.ZT_PEER_ROLE_PLANET:
		return "PLANET"
	}
	return "UNKNOWN"
}

func (n *node) status(nodeID string, effective []networkConfig, events eventHistory) runtimeStatus {
	now := time.Now()
	addresses := make(peerAddresses)
	past := make(peerAddresses)
	var self uint64
	if n != nil {
		self = uint64(C.zt_address(n.core))
	}
	s := runtimeStatus{
		Timestamp: now.UnixMilli(),
		NodeID:    nodeID,
		Networks:  make([]networkStatus, 0, len(effective)),
		Peers:     []peerStatus{},
		Events:    slices.Clone(events),
	}
	for _, net := range effective {
		item := networkStatus{ID: fmt.Sprintf("%016x", net.id), Status: "UNKNOWN", Addresses: []string{}, Routes: []string{}}
		// During socket recovery there is no live SDK. Retained prefixes
		// still guard the TUN but must not appear as active routes.
		if n != nil {
			var name [C.ZT_MAX_NETWORK_SHORT_NAME_LENGTH + 1]C.char
			code := C.zt_network_status(n.core, C.uint64_t(net.id), &name[0], C.size_t(len(name)))
			item.Name = C.GoString(&name[0])
			item.Status = networkLabel(code)
			if link := n.networks[net.id]; code == C.ZT_NETWORK_STATUS_OK && link != nil && link.ready {
				addresses.collect(now, self, link.mac, link.addresses, link.neighbors)
				n.history.collect(net.id, self, link.mac, link.addresses, past)
				for _, addr := range link.addresses {
					item.Addresses = append(item.Addresses, addr.String())
				}
				for _, prefix := range net.routes {
					item.Routes = append(item.Routes, prefix.String())
				}
			}
		}
		s.Networks = append(s.Networks, item)
	}
	if n == nil {
		return s
	}
	s.Online = C.zt_online(n.core) != 0
	var peers [256]C.ZtPeerStatus
	s.PeerCount = int(C.zt_peer_status(n.core, &peers[0], C.size_t(len(peers))))
	for _, peer := range peers[:min(s.PeerCount, len(peers))] {
		path, latency := receivedPath(s.Timestamp, int64(peer.last_rx), int(peer.latency))
		id := uint64(peer.id)
		current := addresses.forPeer(id)
		s.Peers = append(s.Peers, peerStatus{
			ID: fmt.Sprintf("%010x", uint64(peer.id)), Role: peerRole(peer.role),
			Path: path, Latency: latency, Addresses: current, LastKnownAddresses: past.historical(id, current),
		})
	}
	return s
}

func (n *node) idString() string {
	return fmt.Sprintf("%010x", uint64(C.zt_address(n.core)))
}
