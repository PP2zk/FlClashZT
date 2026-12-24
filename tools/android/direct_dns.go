package sing_tun

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	ErrNoNetwork  = errors.New("no physical network")
	ErrBind       = errors.New("physical network binding failed")
	ErrProtect    = errors.New("VPN socket protection failed")
	errDNS        = errors.New("physical DNS lookup failed")
	errDNSBusy    = errors.New("physical DNS capacity exhausted")
	errDNSTimeout = errors.New("physical DNS wait expired")
)

// Android getaddrinfo cannot be interrupted. Account for every native call
// until it returns, even after its waiters have detached or changed networks.
const (
	linkLimit  = 16
	dnsAttempt = 2 * time.Second
	dnsQueue   = 250 * time.Millisecond
)

var nativeSlots = make(chan struct{}, linkLimit+4)

func shorterDNSDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

type DNSAnswer struct {
	IPs       []netip.Addr
	Temporary bool
}
type directLookup func(uint64, string) DNSAnswer
type queryKey struct {
	handle uint64
	host   string
}

type DirectDNS struct {
	NoInternetV6 atomic.Bool
	mu           sync.Mutex
	pending      map[queryKey]*directQuery
	running      map[queryKey]int
	active       int
	changed      chan struct{}
	health       *directHealth
}
type directQuery struct {
	done                    chan struct{}
	waiters, joins, attempt int
	timer                   *time.Timer
	deadline                time.Time
	queued                  time.Duration
	ips                     []netip.Addr
	err                     error
}

// Methods ending in Locked run under d.mu. A timer and a native return
// compete only for their own attempt, never for a replacement's result.
func (d *DirectDNS) finishLocked(key queryKey, q *directQuery, ips []netip.Addr, err error) {
	if d.pending[key] != q {
		return
	}
	delete(d.pending, key)
	close(d.changed)
	d.changed = make(chan struct{})
	q.timer.Stop()
	q.ips, q.err = ips, err
	close(q.done)
}

func (d *DirectDNS) availableLocked(key queryKey) bool {
	return d.active < linkLimit && d.running[key] < 2
}

func (d *DirectDNS) startLocked(key queryKey, q *directQuery, lookup directLookup, limit time.Duration) bool {
	if !d.availableLocked(key) || !time.Now().Before(q.deadline) {
		return false
	}
	select {
	case nativeSlots <- struct{}{}:
	default:
		return false
	}
	d.active++
	d.running[key]++
	q.attempt++
	attempt := q.attempt
	started := time.Now()
	stop := shorterDNSDuration(limit, q.deadline.Sub(started))
	var timer *time.Timer
	timer = time.AfterFunc(stop, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.pending[key] != q || q.timer != timer {
			return
		}
		d.expireLocked(key, q, lookup, limit, stop)
	})
	q.timer = timer
	go func() {
		answer := lookup(key.handle, key.host)
		elapsed := time.Since(started)
		<-nativeSlots
		d.mu.Lock()
		defer d.mu.Unlock()
		d.active--
		d.running[key]--
		if d.running[key] == 0 {
			delete(d.running, key)
		}
		close(d.changed)
		d.changed = make(chan struct{})
		current := d.pending[key] == q && q.attempt == attempt
		if current && elapsed >= stop {
			q.timer.Stop()
			d.expireLocked(key, q, lookup, limit, stop)
			current = false
		}
		result := "success"
		if answer.Temporary {
			result = "temporary"
		} else if len(answer.IPs) == 0 {
			result = "empty"
		}
		if !current || attempt > 1 || elapsed >= time.Second || result != "success" {
			d.observe(q, attempt, elapsed, result, !current)
		}
		if !current {
			return
		}
		q.timer.Stop()
		if len(answer.IPs) > 0 {
			d.finishLocked(key, q, answer.IPs, nil)
		} else if answer.Temporary && attempt == 1 {
			// A single shared retry, with a short delay for transient errors.
			q.timer = time.AfterFunc(shorterDNSDuration(100*time.Millisecond, limit/4), func() {
				d.mu.Lock()
				defer d.mu.Unlock()
				if d.pending[key] == q && !d.startLocked(key, q, lookup, limit) {
					d.finishLocked(key, q, nil, errDNSBusy)
				}
			})
		} else {
			d.finishLocked(key, q, nil, errDNS)
		}
	}()
	return true
}

func (d *DirectDNS) expireLocked(key queryKey, q *directQuery, lookup directLookup, limit, stop time.Duration) {
	d.observe(q, q.attempt, stop, "expired", false)
	if q.attempt == 1 && d.startLocked(key, q, lookup, limit) {
		return
	}
	d.finishLocked(key, q, nil, errors.Join(errDNSTimeout, context.DeadlineExceeded))
}

func (d *DirectDNS) observe(q *directQuery, attempt int, elapsed time.Duration, result string, late bool) {
	if d.health != nil {
		d.health.dns(dnsDetails{Attempt: attempt, NativeMS: elapsed.Milliseconds(), QueueMS: q.queued.Milliseconds(), Joins: q.joins, Result: result, Late: late})
	}
}

func (d *DirectDNS) Addresses(ctx context.Context, handle uint64, host string, lookup directLookup) ([]netip.Addr, error) {
	return d.addresses(ctx, handle, host, lookup, dnsAttempt)
}

func (d *DirectDNS) addresses(ctx context.Context, handle uint64, host string, lookup directLookup, limit time.Duration) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	key := queryKey{handle, host}
	begin := time.Now()
	for {
		d.mu.Lock()
		if err := ctx.Err(); err != nil {
			d.mu.Unlock()
			return nil, err
		}
		if d.pending == nil {
			d.pending = make(map[queryKey]*directQuery)
			d.running = make(map[queryKey]int)
			d.changed = make(chan struct{})
		}
		q := d.pending[key]
		if q == nil {
			if len(d.pending) >= linkLimit || !d.availableLocked(key) {
				changed := d.changed
				d.mu.Unlock()
				left := shorterDNSDuration(dnsQueue, limit) - time.Since(begin)
				if left <= 0 {
					return nil, errDNSBusy
				}
				select {
				case <-ctx.Done():
					return nil, errors.Join(errDNSBusy, ctx.Err())
				case <-time.After(left):
					return nil, errDNSBusy
				case <-changed:
					continue
				}
			}
			q = &directQuery{done: make(chan struct{}), queued: time.Since(begin), deadline: begin.Add(2 * limit)}
			if !d.startLocked(key, q, lookup, limit) {
				d.mu.Unlock()
				return nil, errDNSBusy
			}
			d.pending[key] = q
		} else {
			q.joins++
		}
		q.waiters++
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			d.mu.Lock()
			q.waiters--
			if q.waiters == 0 {
				d.finishLocked(key, q, nil, ctx.Err())
			}
			d.mu.Unlock()
			return nil, errors.Join(errDNSTimeout, ctx.Err())
		case <-q.done:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return slices.Clone(q.ips), q.err
		}
	}
}

// Order only private address slices. Keep IPv6 candidates for specific routes.
func (d *DirectDNS) Order(ips []netip.Addr) {
	if d.NoInternetV6.Load() {
		slices.SortStableFunc(ips, func(a, b netip.Addr) int {
			if a.Is4() == b.Is4() {
				return 0
			}
			if a.Is4() {
				return -1
			}
			return 1
		})
		return
	}
	for i := 1; i < len(ips); i++ {
		if ips[i].Is4() != ips[0].Is4() {
			ips[1], ips[i] = ips[i], ips[1]
			break
		}
	}
}

type DialError struct {
	Family int
	Cause  error
}

func (e *DialError) Error() string { return "physical dial failed" }
func (e *DialError) Unwrap() error { return e.Cause }

func dialReason(reason string, err error) string {
	for _, kind := range []error{ErrNoNetwork, ErrBind, ErrProtect, errDNS, errDNSBusy, errDNSTimeout} {
		if errors.Is(err, kind) {
			reason = kind.Error()
			break
		}
	}
	return reason
}

func classifyDial(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return "timeout"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host unreachable"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "address unavailable"
	case errors.Is(err, syscall.EAFNOSUPPORT):
		return "unsupported family"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "denied"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	return "other"
}

func (r *AppRouter) recordDial(protocol string, err error, s *appState, started time.Time, host string, uid int) {
	reason := dialReason("direct "+protocol+" dial failed", err)
	detail := dialDetails{Protocol: protocol, Code: classifyDial(err), Source: "resolved", Elapsed: time.Since(started).Milliseconds(), SinceLink: -1}
	if !s.selected.IsZero() {
		detail.SinceLink = started.Sub(s.selected).Milliseconds()
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		detail.Source = "literal"
		detail.Family = ip.BitLen()
	}
	var de *DialError
	if errors.As(err, &de) {
		detail.Family = de.Family
	}
	r.health.dial(reason, detail, uid)
	r.logFailure(reason)
}

// A freshly selected network can reject sockets while routes converge.
// Retry only before TCP relay, never on refusal, policy, DNS or timeout.
func (s *appState) retryable(err error, host string) bool {
	if s.handle == 0 || time.Since(s.selected) > time.Second || dialReason("", err) != "" {
		return false
	}
	if ip, e := netip.ParseAddr(host); e == nil && ip.Is6() && s.dns.NoInternetV6.Load() {
		return false
	}
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL)
}
