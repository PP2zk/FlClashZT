package sing_tun

import (
	"context"
	"net"
	"net/netip"
	"time"
)

type dialResult struct {
	conn    net.Conn
	err     error
	family  int
	elapsed int64
}

// Race at most two protected sockets. No application bytes are sent here.
// All candidates share the caller's deadline, including DNS time already spent.
func (d *DirectDNS) DialTCP(ctx context.Context, ips []netip.Addr, dial func(context.Context, netip.Addr) (net.Conn, error)) (net.Conn, error) {
	return d.raceTCP(ctx, ips, dial, 250*time.Millisecond)
}

func (d *DirectDNS) raceTCP(parent context.Context, ips []netip.Addr, dial func(context.Context, netip.Addr) (net.Conn, error), delay time.Duration) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, errDNS
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	results := make(chan dialResult)
	next, running := 0, 0
	var last error
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var tick <-chan time.Time
	launch := func() {
		if timer != nil {
			timer.Stop()
			tick = nil
		}
		ip := ips[next]
		next++
		running++
		more := next < len(ips)
		if more && running < 2 {
			timer = time.NewTimer(delay)
			tick = timer.C
		}
		go func() {
			attempt := ctx
			if more {
				var stop context.CancelFunc
				attempt, stop = context.WithTimeout(ctx, 1500*time.Millisecond)
				defer stop()
			}
			start := time.Now()
			conn, err := dial(attempt, ip)
			result := dialResult{conn, err, ip.BitLen(), time.Since(start).Milliseconds()}
			select {
			case results <- result:
			case <-ctx.Done():
				if conn != nil {
					conn.Close()
				}
				if d.health != nil {
					d.health.candidate(result, "cancelled")
				}
			}
		}()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	launch()
	for running > 0 {
		select {
		case <-ctx.Done():
			return nil, &DialError{Family: ips[next-1].BitLen(), Cause: ctx.Err()}
		case <-tick:
			tick = nil
			if ctx.Err() == nil {
				launch()
			}
		case res := <-results:
			running--
			if err := ctx.Err(); err != nil {
				if res.conn != nil {
					res.conn.Close()
				}
				if d.health != nil {
					d.health.candidate(res, "cancelled")
				}
				return nil, &DialError{Family: res.family, Cause: err}
			}
			if res.err == nil {
				cancel()
				if d.health != nil && (next > 1 || res.elapsed >= delay.Milliseconds()) {
					d.health.candidate(res, "success")
				}
				return res.conn, nil
			}
			if res.conn != nil {
				res.conn.Close()
			}
			last = &DialError{Family: res.family, Cause: res.err}
			if d.health != nil {
				d.health.candidate(res, classifyDial(res.err))
			}
			if next < len(ips) {
				launch()
			}
		}
	}
	return nil, last
}

func (h *directHealth) candidate(r dialResult, code string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.addDetails("TCP candidate", &dialDetails{Protocol: "TCP", Code: code, Source: "resolved", Family: r.family, Elapsed: r.elapsed, SinceLink: -1})
}
