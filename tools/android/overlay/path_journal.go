package ztbridge

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

type wireEvent struct {
	Kind   string `json:"kind"`
	Family int    `json:"family"`
	Result string `json:"result"`
	Slot   int    `json:"slot,omitempty"`
	Tag    string `json:"tag,omitempty"`
}

// Order mirrors HintTrace::Kind. Tags cover the random on-wire ID only,
// never a stable peer address. They allow a paired capture to match one packet.
func wireTag(packet uint64) string {
	b := binary.BigEndian.AppendUint64([]byte("zt-wire-v1:"), packet)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:6])
}

func (j *pathJournal) wire(at int64, trace uint32, packet uint64, kind, family, route, slot, result int) {
	kinds := [...]string{"", "frame", "multicast", "control", "hello", "echo", "push", "rendezvous", "ack", "handshake_ack", "solicitation"}
	results := [...]string{"received", "submitted", "failed"}
	if j == nil || trace == 0 || kind <= 0 || kind >= len(kinds) || result < 0 || result >= len(results) || family != 4 && family != 6 {
		return
	}
	v := &wireEvent{Kind: kinds[kind], Family: family, Result: results[result], Tag: wireTag(packet)}
	row := pathEvent{Timestamp: at, Event: "wire", Trace: trace, Wire: v}
	switch hintState(route) {
	case hintDirect:
		row.Path = "DIRECT"
	case hintRelay:
		row.Path = "RELAY"
		if slot > 0 && slot <= 32 {
			v.Slot = slot
		}
	case hintExpired:
		row.Path = "EXPIRED"
	}
	j.append(row)
}

// The node loop assigns trace IDs independent of network, MAC or node identity.
type pathEvent struct {
	Probe        *probeEvent `json:"probe,omitempty"`
	Wire         *wireEvent  `json:"wire,omitempty"`
	Hint         *hintEvent  `json:"hint,omitempty"`
	Timestamp    int64       `json:"timestampMs"`
	Event        string      `json:"event"`
	Trace        uint32      `json:"trace,omitempty"`
	Path         string      `json:"path,omitempty"`
	PeerActivity bool        `json:"peerActivity,omitempty"`
}
type pathJournal struct {
	sequence uint32
	rows     []pathEvent
	updates  chan []pathEvent
	done     chan struct{}
}

const pathLimit = 96

func openPathJournal(home string) *pathJournal {
	name := filepath.Join(home, "embedded-zerotier", "path-history.json")
	j := &pathJournal{updates: make(chan []pathEvent, 1), done: make(chan struct{})}
	if f, err := os.Open(name); err == nil {
		var rows []pathEvent
		if json.NewDecoder(io.LimitReader(f, 32768)).Decode(&rows) == nil && len(rows) <= pathLimit {
			j.rows = rows
			for _, r := range rows {
				j.sequence = max(j.sequence, r.Trace)
			}
		}
		f.Close()
	}
	go j.run(name)
	return j
}
func (j *pathJournal) nextID() uint32 {
	j.sequence++
	if j.sequence == 0 {
		j.sequence++
	}
	return j.sequence
}
func (j *pathJournal) add(event string, id uint32, result inspection) {
	if j == nil {
		return
	}
	now := time.Now().UnixMilli()
	row := pathEvent{Timestamp: now, Event: event, Trace: id, PeerActivity: result&anyHeard != 0}
	switch {
	case result&viaDirect != 0:
		row.Path = "DIRECT"
	case result&viaRelay != 0:
		row.Path = "RELAY"
	case id != 0:
		row.Path = "UNKNOWN"
	}
	j.append(row)
}

type hintEvent struct {
	Attempt  int    `json:"attempt"`
	Identity bool   `json:"identityReady"`
	Upstream bool   `json:"upstreamPath"`
	Route    string `json:"route,omitempty"`
	Tx       string `json:"tx"`
	FirstRX  string `json:"firstPeerRx,omitempty"`
}

func (j *pathJournal) hint(event string, id uint32, r hintRetry) {
	s := r.state
	h := &hintEvent{Attempt: r.attempts, Identity: s&hintIdentity != 0, Upstream: s&hintUpstream != 0, Tx: "unknown"}
	switch {
	case s&hintQueued != 0:
		h.Tx = "queued"
	case s&hintWaiting != 0:
		h.Tx = "waiting"
	case s&hintSubmitted != 0:
		h.Tx = "submitted"
	case s&hintFailed != 0:
		h.Tx = "failed"
	case s&hintDropped != 0:
		h.Tx = "dropped"
	case s&hintTracked != 0:
		h.Tx = "not_observed"
	}
	switch {
	case s&hintDirect != 0:
		h.Route = "DIRECT"
	case s&hintRelay != 0:
		h.Route = "RELAY"
	case s&hintExpired != 0:
		h.Route = "EXPIRED"
	}
	if s&hintRxDirect != 0 {
		h.FirstRX = "DIRECT"
	} else if s&hintRxRelay != 0 {
		h.FirstRX = "RELAY"
	}
	j.append(pathEvent{Timestamp: time.Now().UnixMilli(), Event: event, Trace: id, Hint: h})
}

func (j *pathJournal) append(row pathEvent) {
	now := max(row.Timestamp, time.Now().UnixMilli())
	retained := j.rows[:0]
	for _, r := range j.rows {
		if r.Timestamp <= now && now-r.Timestamp < 86400000 {
			retained = append(retained, r)
		}
	}
	if len(retained) >= pathLimit {
		retained = retained[1:]
	}
	j.rows = append(retained, row)
	// Replace a queued snapshot, never block packet forwarding on storage.
	select {
	case <-j.updates:
	default:
	}
	j.updates <- append([]pathEvent(nil), j.rows...)
}
func (j *pathJournal) close() {
	close(j.updates)
	<-j.done
}
func (j *pathJournal) run(name string) {
	defer close(j.done)
	var latest []pathEvent
	var due <-chan time.Time
	for {
		select {
		case rows, ok := <-j.updates:
			if !ok {
				if latest != nil {
					_ = writeSnapshot(name, latest)
				}
				return
			}
			latest = rows
			if due == nil {
				due = time.After(500 * time.Millisecond)
			}
		case <-due:
			if writeSnapshot(name, latest) == nil {
				latest = nil
			}
			due = nil
		}
	}
}
