//go:build android && cgo

package ztbridge

import (
	"net/netip"
	"testing"
)

func TestUnderlayWakeUsesLatestSnapshot(t *testing.T) {
	s := &Split{changed: make(chan struct{}, 1)}
	s.routing.Store(newRoutingTable(nil))
	notifications := 0
	s.WatchRoutes(func() {
		notifications++
		if s.ManagedRoutes() != "[]" {
			t.Fatal("unexpected initial routes")
		}
	})
	if notifications != 1 {
		t.Fatal("missing initial route check")
	}
	s.SetUnderlay(1, "192.0.2.7/24", "old", false)
	s.SetUnderlay(0, "", "", false)
	s.SetUnderlay(2, "2001:db8::1/64", "new", true)
	if notifications != 1 || len(s.changed) != 1 {
		t.Fatal("route checks and node wakes must be independent")
	}
	<-s.changed
	current := s.underlay.Load()
	if current.device != "new" || !current.internetV6 || current.handle != 2 || len(current.addresses) != 1 || current.addresses[0] != netip.MustParsePrefix("2001:db8::1/64") {
		t.Fatal("stale underlay")
	}
	s.SetUnderlay(0, "", "", false)
	if len(s.changed) != 1 || s.underlay.Load().handle != 0 {
		t.Fatal("lost disconnect after draining pending wake")
	}
	s.notifyRoutes()
	if notifications != 2 {
		t.Fatal("controller notifications must survive handover")
	}
}
