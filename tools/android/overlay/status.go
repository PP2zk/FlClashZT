package ztbridge

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/fsnotify/fsnotify"
)

type runtimeStatus struct {
	Timestamp int64           `json:"timestampMs"`
	NodeID    string          `json:"nodeId"`
	Online    bool            `json:"online"`
	Networks  []networkStatus `json:"networks"`
	PeerCount int             `json:"peerCount"`
	Peers     []peerStatus    `json:"peers"`
	Events    []statusEvent   `json:"events"`
}

type networkStatus struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Addresses []string `json:"addresses"`
	Routes    []string `json:"routes"`
}

type peerStatus struct {
	ID                 string       `json:"id"`
	Role               string       `json:"role"`
	Path               string       `json:"path"`
	Latency            int          `json:"latencyMs"`
	Addresses          []netip.Addr `json:"addresses,omitempty"`
	LastKnownAddresses []netip.Addr `json:"lastKnownAddresses,omitempty"`
}

type neighbor struct {
	mac     uint64
	expires time.Time
}

// The UI can show expired observations. Only fresh ones can supply a
// bounded discovery hint. Neither is a source of forwarding entries.
type historicalNeighbor struct {
	neighbor
	local    netip.Addr
	localMAC uint64
	retry    hintRetry
}
type addressHistory map[uint64]map[netip.Addr]historicalNeighbor

func (h addressHistory) remember(network uint64, ip netip.Addr, entry historicalNeighbor) {
	entries := h[network]
	if entries == nil {
		entries = make(map[netip.Addr]historicalNeighbor)
		h[network] = entries
	}
	if _, exists := entries[ip]; !exists && len(entries) >= 256 {
		var oldest netip.Addr
		for addr, candidate := range entries {
			if !oldest.IsValid() || candidate.expires.Before(entries[oldest].expires) {
				oldest = addr
			}
		}
		delete(entries, oldest)
	}
	entries[ip] = entry
}

type peerAddresses map[uint64][]netip.Addr

// ZeroTier's MAC::fromAddress XORs each 40-bit node ID with the same
// network mask. Use the SDK's local MAC to cancel that mask per link.
// Only the IDs in the live SDK peer list are ever published.
func (a peerAddresses) add(self, localMAC uint64, local []netip.Prefix, ip netip.Addr, entry neighbor) {
	if self == 0 || localMAC == 0 || !ip.IsGlobalUnicast() || entry.mac == 0 || entry.mac>>40 != localMAC>>40 {
		return
	}
	id := self ^ localMAC ^ entry.mac
	if id == 0 || id == self || slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Addr() == ip }) {
		return
	}
	a[id] = append(a[id], ip)
}

func (a peerAddresses) collect(now time.Time, self, localMAC uint64, local []netip.Prefix, neighbors map[netip.Addr]neighbor) {
	for ip, entry := range neighbors {
		if entry.expires.After(now) {
			a.add(self, localMAC, local, ip, entry)
		}
	}
}

func (h addressHistory) collect(network, self, localMAC uint64, local []netip.Prefix, past peerAddresses) {
	for ip, entry := range h[network] {
		past.add(self, localMAC, local, ip, entry.neighbor)
	}
}

func (a peerAddresses) forPeer(id uint64) []netip.Addr {
	ips := a[id]
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips)
}

func (a peerAddresses) historical(id uint64, current []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(a.forPeer(id), func(ip netip.Addr) bool { return slices.Contains(current, ip) })
}

type statusEvent struct {
	Timestamp int64  `json:"timestampMs"`
	Event     string `json:"event"`
}

type eventHistory []statusEvent

func (events *eventHistory) record(event string) {
	const limit = 32
	if len(*events) == limit {
		copy(*events, (*events)[1:])
		*events = (*events)[:limit-1]
	}
	*events = append(*events, statusEvent{time.Now().UnixMilli(), event})
}

// Signed milliseconds from Peer::received. A cached path, an unconfirmed
// endpoint and a recent authenticated packet have different meanings.
func receivedPath(now, lastRx int64, latency int) (string, int) {
	if lastRx < 0 {
		if age := now + lastRx; age >= 0 && age < 30000 {
			return "RELAY", -1
		}
	} else if lastRx > 0 {
		if age := now - lastRx; age >= 0 && age < 30000 {
			return "DIRECT", latency
		}
	}
	return "UNKNOWN", -1
}

// Only the node loop touches SDK state. One worker handles all disk I/O
// and requests a snapshot only while the UI renews its short lease.
type statusFeed struct {
	request chan struct{}
	reply   chan runtimeStatus
	stop    chan struct{}
	done    chan struct{}
}

func startStatusFeed(home string) *statusFeed {
	f := &statusFeed{make(chan struct{}), make(chan runtimeStatus), make(chan struct{}), make(chan struct{})}
	go f.run(filepath.Join(home, "embedded-zerotier"))
	return f
}

func (f *statusFeed) close() {
	close(f.stop)
	<-f.done
}

func (f *statusFeed) run(dir string) {
	defer close(f.done)
	name := filepath.Join(dir, "status.json")
	request := filepath.Join(dir, "status.request")
	_ = os.Remove(name)
	defer os.Remove(name)
	// Watch the directory before checking the lease so a UI request cannot
	// fall between startup and subscription. Retain polling on watch failure.
	var events <-chan fsnotify.Event
	var failures <-chan error
	watcher, err := fsnotify.NewWatcher()
	if err == nil {
		defer watcher.Close()
		if watcher.Add(dir) == nil {
			events, failures = watcher.Events, watcher.Errors
		}
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	published, active := false, false
	for {
		select {
		case <-f.stop:
			return
		case e, ok := <-events:
			if !ok {
				events, failures = nil, nil
			} else if active || e.Name != request {
				continue
			}
		case <-failures:
			// A dropped event can hide the first request. Recheck now and
			// fall back to bounded polling for this generation.
			events, failures = nil, nil
			_ = watcher.Close()
		case <-timer.C:
		}
		active = statusRequested(request)
		if active || events == nil {
			timer.Reset(time.Second)
		}
		if !active {
			if published {
				_ = os.Remove(name)
				published = false
			}
			continue
		}
		select {
		case <-f.stop:
			return
		case f.request <- struct{}{}:
			// The node loop always replies before processing another event.
			snapshot := <-f.reply
			if publishStatus(name, snapshot) == nil {
				published = true
			}
		}
	}
}

func statusRequested(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	age := time.Since(info.ModTime())
	return age >= 0 && age < 6*time.Second
}

func publishStatus(name string, snapshot runtimeStatus) error {
	return writeSnapshot(name, snapshot)
}

func writeSnapshot(name string, snapshot any) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".status-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(snapshot)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}
