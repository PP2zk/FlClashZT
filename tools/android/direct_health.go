package sing_tun

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/fakeip"
)

// Only fixed event names from this package. No socket, UID, host or error text.
type dialDetails struct {
	Protocol  string `json:"protocol"`
	Code      string `json:"code"`
	Source    string `json:"source"`
	Family    int    `json:"addressBits"`
	Elapsed   int64  `json:"elapsedMs"`
	SinceLink int64  `json:"linkAgeMs"`
}
type recoveryKey struct {
	uid      int
	protocol string
}
type dnsDetails struct {
	Attempt  int    `json:"attempt"`
	NativeMS int64  `json:"nativeMs"`
	QueueMS  int64  `json:"queueMs"`
	Joins    int    `json:"joins"`
	Result   string `json:"result"`
	Late     bool   `json:"late"`
}
type udpTrace struct {
	ID         uint64 `json:"flowId,omitempty"`
	Generation int    `json:"generation"`
}
type udpDetails struct {
	udpTrace
	SendAge  int64 `json:"sendAgeMs"`
	ReplyAge int64 `json:"replyAgeMs"`
	Sent     int   `json:"sent"`
	Received int   `json:"received"`
	Pending  int   `json:"pending"`
}
type ownerDetails struct {
	Trace     udpTrace `json:"trace"`
	recovered bool
	Reason    string `json:"reason"`
	Route     string `json:"route"`
	Wait      int64  `json:"queueMs"`
	Retries   int    `json:"retries"`
	HadFlow   bool   `json:"hadFlow"`
	Tuples    int    `json:"tuples"`
}
type directEvent struct {
	Pause   *pauseDetails     `json:"pause,omitempty"`
	UDP     *udpDetails       `json:"udp,omitempty"`
	Owner   *ownerDetails     `json:"owner,omitempty"`
	DNS     *dnsDetails       `json:"dns,omitempty"`
	Dial    *dialDetails      `json:"dial,omitempty"`
	Owners  int               `json:"owners,omitempty"`
	Targets int               `json:"targets,omitempty"`
	Pool    *fakeip.PoolStats `json:"pool,omitempty"`
	Time    int64             `json:"timestampMs"`
	Name    string            `json:"event"`
	Count   int               `json:"count"`
}
type directHealth struct {
	tuples map[udpTuple]struct{}
	// Bounded transient sets for one burst. Only their sizes are serialized.
	owners     map[int]struct{}
	targets    map[netip.Addr]struct{}
	lastPool   fakeip.PoolStats
	pending    map[recoveryKey]time.Time
	fresh      bool
	mu         sync.Mutex
	events     []directEvent
	dirty      chan struct{}
	stop, done chan struct{}
	failed     bool
}

const historyLimit = 64

// Start once before forwarding starts. Reuse the private, backup-excluded
// directory so stopping the VPN does not destroy the incident history.
func (r *AppRouter) StartDiagnostics(home string) {
	if home == "" {
		return
	}
	dir := filepath.Join(home, "embedded-zerotier")
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	path := filepath.Join(dir, "direct-health.json")
	h := &r.health
	if info, err := os.Stat(path); err == nil && info.Size() < 32768 {
		if data, err := os.ReadFile(path); err == nil {
			var previous []directEvent
			if json.Unmarshal(data, &previous) == nil && len(previous) <= historyLimit {
				h.events = previous
			}
		}
	}
	h.fresh = true
	h.lastPool = fakeip.Stats()
	h.dirty = make(chan struct{}, 1)
	h.stop = make(chan struct{})
	h.done = make(chan struct{})
	go h.write(path)
}
func (h *directHealth) close() {
	if h.stop != nil {
		close(h.stop)
		<-h.done
	}
}
func (h *directHealth) failure(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failed = true
	h.add(name)
}
func (h *directHealth) dial(name string, d dialDetails, uid int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dirty == nil {
		return
	}
	h.failed = true
	now := time.Now()
	if h.pending == nil {
		h.pending = make(map[recoveryKey]time.Time)
	}
	h.expirePending(now)
	key := recoveryKey{uid, d.Protocol}
	if _, ok := h.pending[key]; ok || len(h.pending) < 64 {
		h.pending[key] = now
	}
	h.addDetails(name, &d)
}
func (h *directHealth) expirePending(now time.Time) {
	for key, t := range h.pending {
		if now.Sub(t) > time.Minute {
			delete(h.pending, key)
		}
	}
}
func (h *directHealth) directSuccess(protocol string, uid int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := recoveryKey{uid, protocol}
	failed, ok := h.pending[key]
	delete(h.pending, key)
	if ok && time.Since(failed) <= time.Minute {
		h.add(protocol + " same owner success")
	} else if h.failed {
		h.add(protocol + " success")
	}
	h.failed = false
}
func (h *directHealth) event(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if name == "network selected" || name == "addresses changed" || name == "network grace" {
		h.failed = true
	}
	h.add(name)
}
func (h *directHealth) mapping(protocol string, reason error, uid int, ip netip.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dirty == nil {
		return
	}
	h.failed = true
	// Only these local sentinel errors may become event names.
	kind := "invalid destination"
	switch reason {
	case missingFake:
		kind = "fake mapping missing"
	case malformedFake:
		kind = "fake host malformed"
	case literalFake:
		kind = "fake host literal"
	}
	h.add(protocol + " " + kind)
	if h.owners == nil {
		h.owners = make(map[int]struct{})
		h.targets = make(map[netip.Addr]struct{})
	}
	if len(h.owners) < 64 {
		h.owners[uid] = struct{}{}
	}
	if len(h.targets) < 64 {
		h.targets[ip] = struct{}{}
	}
	e := &h.events[len(h.events)-1]
	e.Owners = len(h.owners)
	e.Targets = len(h.targets)
	stats := fakeip.Stats()
	e.Pool = &stats
}

func (h *directHealth) samplePool() {
	h.mu.Lock()
	defer h.mu.Unlock()
	stats := fakeip.Stats()
	last := h.lastPool
	if stats.Opens != last.Opens || stats.Evictions != last.Evictions || stats.Exhausted != last.Exhausted || stats.StorageErrors != last.StorageErrors || stats.Flushes != last.Flushes {
		h.add("fake pool changed")
		h.events[len(h.events)-1].Pool = &stats
	}
	h.lastPool = stats
}

func (h *directHealth) add(name string) { h.addDetails(name, nil) }
func sameDial(a, b *dialDetails) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Code == b.Code && a.Protocol == b.Protocol && a.Source == b.Source && a.Family == b.Family
}
func (h *directHealth) addDetails(name string, d *dialDetails) {
	h.appendEvent(name, d, nil, nil)
}
func (h *directHealth) dns(detail dnsDetails) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.appendEvent("physical DNS attempt", nil, &detail, nil)
}
func sameDNS(a, b *dnsDetails) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Attempt == b.Attempt && a.Late == b.Late && a.Result == b.Result
}
func (h *directHealth) routeEvent(name string, trace udpTrace) {
	h.udpEvent(name, &udpDetails{udpTrace: trace, SendAge: -1, ReplyAge: -1})
}

func (h *directHealth) flowEvent(name string, f *appFlow, now time.Time) {
	age := func(t time.Time) int64 {
		if t.IsZero() {
			return -1
		}
		return now.Sub(t).Milliseconds()
	}
	h.udpEvent(name, &udpDetails{
		udpTrace: f.trace, SendAge: age(f.lastSend), ReplyAge: age(f.lastReply),
		Sent: f.sent, Received: f.received, Pending: len(f.pending),
	})
}
func (h *directHealth) udpEvent(name string, detail *udpDetails) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dirty == nil {
		return
	}
	switch name {
	case "UDP send expired", "UDP reply timeout", "UDP read failed", "UDP reply failed", "direct UDP write failed", "UDP flow queue full":
		h.failed = true
	}
	h.add(name)
	h.events[len(h.events)-1].UDP = detail
}

func (h *directHealth) ownerEvent(k udpTuple, info *ownerDetails) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dirty == nil {
		return
	}
	name := "UDP UID unknown"
	switch info.Reason {
	case "":
		name = "UDP classification delayed"
	case "package":
		name = "UDP package unknown"
	case "changed":
		name = "UDP ownership conflict"
	}
	if info.Reason != "" && info.Reason != "changed" && info.recovered {
		name += " recovered"
	}
	h.appendEvent(name, nil, nil, info)
	if h.tuples == nil {
		h.tuples = make(map[udpTuple]struct{})
	}
	if len(h.tuples) < 64 {
		h.tuples[k] = struct{}{}
	}
	e := h.events[len(h.events)-1].Owner
	e.Tuples = len(h.tuples)
	if info.Wait > e.Wait {
		e.Wait = info.Wait
	}
}
func sameOwner(a, b *ownerDetails) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Trace == b.Trace && a.Reason == b.Reason && a.Route == b.Route && a.HadFlow == b.HadFlow && a.Retries == b.Retries
}
func (h *directHealth) appendEvent(name string, d *dialDetails, dns *dnsDetails, owner *ownerDetails) {
	if h.dirty == nil {
		return
	}
	now := time.Now().UnixMilli()
	n := len(h.events)
	if name != "TCP candidate" && n > 0 && h.events[n-1].UDP == nil && !h.fresh && h.events[n-1].Name == name && sameDial(h.events[n-1].Dial, d) && sameDNS(h.events[n-1].DNS, dns) && sameOwner(h.events[n-1].Owner, owner) && now-h.events[n-1].Time < 5000 && now >= h.events[n-1].Time {
		h.events[n-1].Count++
	} else {
		if n == historyLimit {
			h.events = h.events[1:]
		}
		h.fresh = false
		h.owners = nil
		h.targets = nil
		h.tuples = nil
		h.events = append(h.events, directEvent{Owner: owner, Time: now, Name: name, Count: 1, Dial: d, DNS: dns})
	}
	select {
	case h.dirty <- struct{}{}:
	default:
	}
}
func (h *directHealth) write(path string) {
	defer close(h.done)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	flush := func() {
		h.mu.Lock()
		if len(h.events) == 0 {
			h.mu.Unlock()
			return
		}
		data, err := json.Marshal(h.events)
		h.mu.Unlock()
		if err != nil {
			return
		}
		tmp := path + ".tmp"
		if os.WriteFile(tmp, data, 0600) != nil || os.Rename(tmp, path) != nil {
			_ = os.Remove(tmp)
		}
	}
	for {
		select {
		case <-tick.C:
			h.samplePool()
			h.mu.Lock()
			h.expirePending(time.Now())
			if n := len(h.events); n > 0 && time.Now().UnixMilli()-h.events[n-1].Time >= 5000 {
				h.owners = nil
				h.targets = nil
				h.tuples = nil
			}
			h.mu.Unlock()
		case <-h.stop:
			h.samplePool()
			flush()
			return
		case <-h.dirty:
			flush()
			select {
			case <-h.stop:
				h.samplePool()
				flush()
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
}

// Counts belong to one VPN generation. No per-app or per-destination state.
type vpnActivity struct {
	inbound, queries, replies, slow, failed atomic.Int64
}

type pauseDetails struct {
	Awake   int64 `json:"awakeMs"`
	Sleep   int64 `json:"sleepMs"`
	Inbound int64 `json:"tunArrivals"`
	Queries int64 `json:"dnsStarted"`
	Replies int64 `json:"dnsWritten"`
	Slow    int64 `json:"dnsSlow"`
	Failed  int64 `json:"dnsFailed"`
	Flows   int   `json:"expiredFlows"`
	Pending int   `json:"expiredQueries"`
}

// MonitorCore runs once for the VPN lifetime, including when local history is unavailable.
func (r *AppRouter) MonitorCore() {
	last := time.Now()
	var lastSlow, lastFailed int64
	var lastReport time.Time
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			now := time.Now() // ticker timestamps can predate a suspension
			if now.Sub(last) >= 6*time.Second {
				r.resume("core scheduling gap", now.Sub(last).Milliseconds(), 0, now)
			}
			// Capture DNS-only trouble even when both heartbeats are healthy.
			slow, failed := r.activity.slow.Load(), r.activity.failed.Load()
			if (slow != lastSlow || failed != lastFailed) && now.Sub(lastReport) >= 10*time.Second {
				lastReport = now
				r.health.snapshot("UDP DNS relay degraded", r.activity.snapshot())
				lastSlow, lastFailed = slow, failed
			}
			last = now
		}
	}
}

// Android uptime excludes deep sleep. The service samples elapsedRealtime too.
func (r *AppRouter) ServiceGap(awake, sleep int64) {
	if awake < 0 || sleep < 0 || (awake < 6000 && sleep < 6000) {
		return
	}
	r.resume("service scheduling gap", awake, sleep, time.Now())
}

func (r *AppRouter) resume(name string, awake, sleep int64, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	detail := r.activity.snapshot()
	detail.Awake, detail.Sleep = awake, sleep
	for k, f := range r.flows {
		if r.expireLocked(k, f, now) {
			detail.Flows++
		}
	}
	d := &r.state.Load().dns
	d.mu.Lock()
	for key, q := range d.pending {
		if !now.Before(q.deadline) {
			d.finishLocked(key, q, nil, errDNSTimeout)
			detail.Pending++
		}
	}
	d.mu.Unlock()
	r.health.snapshot(name, detail)
}

func (a *vpnActivity) snapshot() *pauseDetails {
	return &pauseDetails{Inbound: a.inbound.Load(), Queries: a.queries.Load(), Replies: a.replies.Load(), Slow: a.slow.Load(), Failed: a.failed.Load()}
}

func (h *directHealth) snapshot(name string, detail *pauseDetails) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dirty == nil {
		return
	}
	h.fresh = true
	h.add(name)
	h.events[len(h.events)-1].Pause = detail
}
