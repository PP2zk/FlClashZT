//go:build android && cgo

package tun

/*
#cgo LDFLAGS: -landroid
#include <android/multinetwork.h>
#include <netdb.h>
#include <stdlib.h>
#include <arpa/inet.h>
static int physical_lookup(net_handle_t network, const char *name, char *out, int limit) {
    struct addrinfo hints = {0}, *answers = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG;
    if (android_getaddrinfofornetwork(network, name, NULL, &hints, &answers)) return 0;
    int n = 0;
    for (struct addrinfo *a = answers; a && n < limit; a = a->ai_next) {
        if (a->ai_family != AF_INET && a->ai_family != AF_INET6) continue;
        if (!getnameinfo(a->ai_addr, a->ai_addrlen, out + n * 64, 64, NULL, 0, NI_NUMERICHOST)) n++;
    }
    freeaddrinfo(answers);
    return n;
}
*/
import "C"

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// The NDK resolver uses the chosen Android network and its DNS cache.
// Limit outstanding libc calls even when a caller cancels during handoff.
var resolving = make(chan struct{}, 16)

func physicalAddresses(ctx context.Context, handle uint64, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	select {
	case resolving <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	result := make(chan []netip.Addr, 1)
	go func() {
		defer func() { <-resolving }()
		name := C.CString(host)
		defer C.free(unsafe.Pointer(name))
		var data [16][64]C.char
		n := int(C.physical_lookup(C.net_handle_t(handle), name, &data[0][0], 16))
		var ips []netip.Addr
		for i := 0; i < n; i++ {
			if ip, err := netip.ParseAddr(C.GoString(&data[i][0])); err == nil && ip.IsGlobalUnicast() {
				ips = append(ips, ip.Unmap())
			}
		}
		result <- ips
	}()
	select {
	case ips := <-result:
		if len(ips) == 0 {
			return nil, errors.New("physical DNS lookup failed")
		}
		return ips, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func PhysicalDialer(protect func(int) bool) func(context.Context, uint64, string, string, uint16) (net.Conn, error) {
	return func(ctx context.Context, handle uint64, protocol, host string, port uint16) (net.Conn, error) {
		if handle == 0 {
			return nil, errors.New("no physical network")
		}
		ips, err := physicalAddresses(ctx, handle, host)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
			var failure error
			err := raw.Control(func(fd uintptr) {
				if !protect(int(fd)) {
					failure = errors.New("VPN socket protection failed")
					return
				}
				if rc, e := C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd)); rc != 0 {
					failure = e
					if failure == nil {
						failure = errors.New("physical network binding failed")
					}
				}
			})
			if err != nil {
				return err
			}
			return failure
		}}
		// Try the alternate family early if the first address is unreachable.
		for i := 1; i < len(ips); i++ {
			if ips[i].Is4() != ips[0].Is4() {
				ips[i], ips[1] = ips[1], ips[i]
				break
			}
		}
		for i, ip := range ips {
			d.Timeout = 0
			if i+1 < len(ips) {
				d.Timeout = 1500 * time.Millisecond
			}
			var conn net.Conn
			conn, err = d.DialContext(ctx, protocol, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, err
	}
}
