package ztbridge

import (
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// A candidate only identifies a HELLO destination. It never enters the
// neighbor table, participates in forwarding or authorizes network membership.
type publicPath struct {
	Network, LocalMAC, MAC uint64
	Hop                    netip.Addr
	Endpoints              [2]netip.AddrPort
	Seen                   [2]int64
}
type publicStore struct {
	Self string
	Rows []publicPath
}
type publicHistory struct {
	self, file string
	prune      time.Time
	paths      map[destination]publicPath
	dirty      bool
}
type publicBudget struct {
	last   time.Time
	family [2]probeBudget
}
type probeBudget struct {
	next, cooldown time.Time
	history, offer netip.AddrPort
	tries, skipped int
}
type probeResult int

const (
	probeLookup  probeResult = -2
	probeFailed  probeResult = -1
	probeSkipped probeResult = 0
	probeSent    probeResult = 1
)

type offerReader func(network, mac uint64, trace uint32, now time.Time, family int) netip.AddrPort
type probeEvent struct {
	Family     int    `json:"family"`
	Source     string `json:"source"`
	Result     string `json:"result"`
	History    string `json:"history,omitempty"`
	Offer      string `json:"offer,omitempty"`
	Generation uint32 `json:"generation"`
}
type publicKey struct{ network, mac uint64 }

const publicTTL = 6 * time.Hour
const publicLimit = 256

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
var benchmarkSpace = netip.MustParsePrefix("198.18.0.0/15")

func publicAddress(a netip.AddrPort) bool {
	ip := a.Addr()
	return a.Port() != 0 && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!sharedSpace.Contains(ip) && !benchmarkSpace.Contains(ip)
}
func (r publicPath) fresh(now time.Time, i int) bool {
	age := now.UnixMilli() - r.Seen[i]
	return age >= 0 && age < publicTTL.Milliseconds() && publicAddress(r.Endpoints[i]) && r.Endpoints[i].Addr().Is4() == (i == 0)
}
func openPublic(home, self string, now time.Time, networks []networkConfig) *publicHistory {
	h := &publicHistory{self: self, file: filepath.Join(home, "embedded-zerotier", "public-paths.json"), paths: make(map[destination]publicPath)}
	f, err := os.Open(h.file)
	if err != nil {
		return h
	}
	defer f.Close()
	var store publicStore
	h.dirty = true
	if json.NewDecoder(io.LimitReader(f, 128<<10)).Decode(&store) != nil || store.Self != self || len(store.Rows) > publicLimit {
		return h
	}
	for _, r := range store.Rows {
		if r.Hop.Zone() != "" || !r.Hop.IsGlobalUnicast() || (!r.fresh(now, 0) && !r.fresh(now, 1)) {
			continue
		}
		for _, n := range networks {
			if n.id == r.Network {
				h.paths[destination{r.Network, r.Hop}] = r
				break
			}
		}
	}
	return h
}
func (h *publicHistory) save(now time.Time) {
	if !h.dirty && now.Before(h.prune) {
		return
	}
	h.prune = now.Add(time.Minute)
	store := publicStore{Self: h.self}
	for d, r := range h.paths {
		for i, a := range r.Endpoints {
			if (a.IsValid() || r.Seen[i] != 0) && !r.fresh(now, i) {
				r.Endpoints[i] = netip.AddrPort{}
				r.Seen[i] = 0
				h.dirty = true
				h.paths[d] = r
			}
		}
		if r.Seen == [2]int64{} {
			delete(h.paths, d)
			continue
		}
	}
	if !h.dirty {
		return
	}
	for _, r := range h.paths {
		store.Rows = append(store.Rows, r)
	}
	if writeSnapshot(h.file, store) == nil {
		h.dirty = false
	}
}
func (h *publicHistory) invalidate(d destination, mac uint64) {
	if old, ok := h.paths[d]; ok && old.MAC != mac {
		delete(h.paths, d)
		h.dirty = true
	}
}
func (h *publicHistory) remember(now time.Time, d destination, l *link, mac uint64, ep netip.AddrPort, verified func() bool) {
	if !l.ready || !l.canonical(mac) || !d.hop.IsGlobalUnicast() || !publicAddress(ep) || l.owns(d.hop) {
		return
	}
	current := l.neighbors[d.hop]
	if current.mac != mac || !current.expires.After(now) {
		return
	}
	i := 0
	if !ep.Addr().Is4() {
		i = 1
	}
	r, ok := h.paths[d]
	if r.LocalMAC != l.mac || r.MAC != mac {
		r = publicPath{Network: d.network, Hop: d.hop, LocalMAC: l.mac, MAC: mac}
	}
	if r.Endpoints[i] == ep && now.UnixMilli()-r.Seen[i] < 60000 && now.UnixMilli() >= r.Seen[i] {
		return
	}
	if !verified() {
		return
	}
	if !ok && len(h.paths) >= publicLimit {
		var oldest destination
		var stamp int64
		for k, p := range h.paths {
			if t := max(p.Seen[0], p.Seen[1]); !oldest.hop.IsValid() || t < stamp {
				oldest, stamp = k, t
			}
		}
		delete(h.paths, oldest)
	}
	r.Endpoints[i], r.Seen[i] = ep, now.UnixMilli()
	h.paths[d] = r
	h.dirty = true
}
func (h *publicHistory) candidate(now time.Time, d destination, l *link, known uint64) (publicPath, bool) {
	r, ok := h.paths[d]
	return r, ok && l.ready && r.LocalMAC == l.mac && l.canonical(r.MAC) && !l.owns(d.hop) && (known == 0 || known == r.MAC) && (r.fresh(now, 0) || r.fresh(now, 1))
}

// Ignore reordered address notifications. Keep the shared minimum gap on changes.
func (n *publicRecovery) linkChanged(prev, next *underlay) {
	n.ready = [2]bool{}
	for _, a := range next.addresses {
		if a.Addr().Is4() {
			n.ready[0] = true
		} else if next.internetV6 && publicAddress(netip.AddrPortFrom(a.Addr(), 1)) {
			n.ready[1] = true
		}
	}
	for i := 0; i < 2; i++ {
		if prev != nil && !familyChanged(prev, next, i) {
			continue
		}
		for key, b := range n.budgets {
			b.family[i].reset()
			n.budgets[key] = b
		}
	}
}

func familyChanged(a, b *underlay, i int) bool {
	if a.handle != b.handle || a.device != b.device || (i == 1 && a.internetV6 != b.internetV6) {
		return true
	}
	for _, pair := range [][2]*underlay{{a, b}, {b, a}} {
		for _, p := range pair[0].addresses {
			if p.Addr().Is4() == (i == 0) && !slices.Contains(pair[1].addresses, p) {
				return true
			}
		}
	}
	return false
}

func relation(a, b netip.AddrPort) string {
	if !b.IsValid() {
		return ""
	}
	if a == b {
		return "same"
	}
	return "different"
}

func (n *publicRecovery) recordProbe(trace uint32, family int, source, result string, ep, hist, offer netip.AddrPort) {
	j := n.watch.journal
	if j == nil || trace == 0 {
		return
	}
	event := "public_skipped"
	if result == "submitted" {
		event = "public_probe"
	}
	if result == "verified" {
		event = "public_verified"
	}
	j.append(pathEvent{Timestamp: time.Now().UnixMilli(), Trace: trace, Event: event,
		Probe: &probeEvent{Family: 4 + 2*family, Source: source, Result: result, History: relation(ep, hist), Offer: relation(ep, offer), Generation: n.generation}})
}

func (b *probeBudget) reset() { *b = probeBudget{cooldown: b.cooldown} }

// A new endpoint can shorten backoff but cannot bypass the minimum gap.
// No timer. Only queued or current application demand can advance this schedule.
func (b *probeBudget) attempt(now time.Time, hist, offer netip.AddrPort, send func(string, netip.AddrPort) probeResult) {
	if (!hist.IsValid() && !offer.IsValid()) || now.Before(b.cooldown) {
		return
	}
	changed := hist.IsValid() && hist != b.history || offer.IsValid() && offer != b.offer
	if !changed && now.Before(b.next) {
		return
	}
	b.history, b.offer = hist, offer
	b.cooldown = now.Add(2 * time.Second)
	sent := false
	if offer.IsValid() {
		sent = send("rendezvous", offer) == probeSent
	}
	if hist.IsValid() && hist != offer {
		if send("history", hist) == probeSent {
			sent = true
		}
	}
	if !sent {
		b.next = now.Add((2 * time.Second) << min(b.skipped, 4))
		b.skipped = min(b.skipped+1, 4)
		return
	}
	b.skipped = 0
	b.next = now.Add(min(time.Minute, (2*time.Second)<<min(b.tries, 5)))
	b.tries = min(b.tries+1, 5)
}

func (n *publicRecovery) complete(now time.Time, d destination, mac uint64, read func() inspection) {
	if _, active := n.watch.pending[d]; active {
		key := publicKey{d.network, mac}
		if b, ok := n.budgets[key]; ok {
			for i := range b.family {
				b.family[i].reset()
			}
			n.budgets[key] = b
		}
	}
	n.watch.received(now, d, read)
}

type publicRecovery struct {
	public     *publicHistory
	offers     offerReader
	generation uint32
	ready      [2]bool
	budgets    map[publicKey]publicBudget
	tracking   map[destination]uint64
	watch      pathWatch
	history    addressHistory
}

func (n *publicRecovery) recoverPeer(now time.Time, d destination, l *link, known uint64, watch func(uint64, uint32), send func(uint64, netip.AddrPort) probeResult) {
	p, active := n.watch.pending[d]
	if !active || n.public == nil || !l.ready || now.Sub(p.last) > neighborLifetime {
		return
	}
	hist := n.history[d.network][d.hop]
	if known == 0 && hist.expires.After(now) && hist.localMAC == l.mac && l.owns(hist.local) {
		known = hist.mac
	}
	r, ok := n.public.candidate(now, d, l, known)
	if ok {
		known = r.MAC
	}
	if !l.canonical(known) {
		return
	}
	n.watch.trace(d, &p)
	n.watch.pending[d] = p
	if n.tracking == nil {
		n.tracking = make(map[destination]uint64)
	}
	if len(n.tracking) < 128 || n.tracking[d] != 0 {
		n.tracking[d] = known
		watch(known, p.trace)
	}
	if !ok && n.offers == nil {
		return
	}
	// A routine neighbor refresh during a healthy conversation needs no extra HELLO.
	if last, ok := n.watch.observations[d]; ok && now.Sub(last.at) < 2*time.Second {
		return
	}
	if n.budgets == nil {
		n.budgets = make(map[publicKey]publicBudget)
	}
	key := publicKey{d.network, known}
	b, exists := n.budgets[key]
	if !exists && len(n.budgets) >= publicLimit {
		for k, v := range n.budgets {
			if now.Sub(v.last) > time.Minute {
				delete(n.budgets, k)
			}
		}
		if len(n.budgets) >= publicLimit {
			return
		}
	}
	if now.Sub(b.last) > demandLifetime {
		b = publicBudget{}
	}
	b.last = now
	for i := range b.family {
		if !n.ready[i] {
			continue
		}
		var hist, offer netip.AddrPort
		if ok && r.fresh(now, i) {
			hist = r.Endpoints[i]
		}
		if n.offers != nil {
			a := n.offers(d.network, known, p.trace, now, i)
			if publicAddress(a) && a.Addr().Is4() == (i == 0) {
				offer = a
			}
		}
		b.family[i].attempt(now, hist, offer, func(source string, a netip.AddrPort) probeResult {
			result := send(known, a)
			label := "skipped"
			switch result {
			case probeSent:
				label = "submitted"
			case probeFailed:
				label = "failed"
			case probeLookup:
				label = "lookup"
			}
			n.recordProbe(p.trace, i, source, label, a, hist, offer)
			return result
		})
	}
	n.budgets[key] = b
}
