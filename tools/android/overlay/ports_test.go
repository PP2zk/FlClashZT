package ztbridge

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPortCache(t *testing.T) {
	home := t.TempDir()
	if loadPorts(home) != (udpPorts{}) {
		t.Fatal("nonempty new cache")
	}
	if err := os.Mkdir(filepath.Dir(portFile(home)), 0700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []udpPorts{{41340, 53212}, {39000, 53212}, {39000, 0}, {0, 56000}} {
		if err := p.save(home); err != nil {
			t.Fatal(err)
		}
		if got := loadPorts(home); got != p {
			t.Fatalf("got %v, want %v", got, p)
		}
	}
	data, err := os.ReadFile(portFile(home))
	if err != nil {
		t.Fatal(err)
	}
	data[5] ^= 1
	for _, bad := range [][]byte{data, data[:4]} {
		if err := os.WriteFile(portFile(home), bad, 0600); err != nil {
			t.Fatal(err)
		}
		if loadPorts(home) != (udpPorts{}) {
			t.Fatal("invalid ports retained")
		}
	}
}
func TestPortRecheck(t *testing.T) {
	start := time.Now()
	var idle portRecheck
	idle.registered(start)
	if idle.ready(start.Add(time.Minute)) {
		t.Fatal("unnecessary check")
	}
	changed := portRecheck{pending: true}
	if changed.ready(start) {
		t.Fatal("before registration")
	}
	changed.registered(start)
	changed.registered(start.Add(15 * time.Second))
	if changed.ready(start.Add(19*time.Second)) || !changed.ready(start.Add(22*time.Second)) || changed.ready(start.Add(time.Minute)) {
		t.Fatal("expected exactly one delayed check")
	}
}
