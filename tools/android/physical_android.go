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
    int status = android_getaddrinfofornetwork(network, name, NULL, &hints, &answers);
    if (status != 0) return status == EAI_AGAIN ? -1 : 0;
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

	"github.com/metacubex/mihomo/listener/sing_tun"
)

func lookupPhysical(handle uint64, host string) sing_tun.DNSAnswer {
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
	return sing_tun.DNSAnswer{IPs: ips, Temporary: n < 0}
}

func PhysicalDialer(protect func(int) bool) func(context.Context, *sing_tun.DirectDNS, uint64, string, string, uint16) (net.Conn, error) {
	return func(ctx context.Context, dns *sing_tun.DirectDNS, handle uint64, protocol, host string, port uint16) (net.Conn, error) {
		if handle == 0 {
			return nil, sing_tun.ErrNoNetwork
		}
		ips, err := dns.Addresses(ctx, handle, host, lookupPhysical)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
			var failure error
			err := raw.Control(func(fd uintptr) {
				if !protect(int(fd)) {
					failure = sing_tun.ErrProtect
					return
				}
				if rc, e := C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd)); rc != 0 {
					failure = errors.Join(sing_tun.ErrBind, e)
				}
			})
			if err != nil {
				return err
			}
			return failure
		}}
		dns.Order(ips)
		if protocol == "tcp" && len(ips) > 1 {
			return dns.DialTCP(ctx, ips, func(attempt context.Context, ip netip.Addr) (net.Conn, error) {
				return d.DialContext(attempt, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			})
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
			err = &sing_tun.DialError{Family: ip.BitLen(), Cause: err}
			if ctx.Err() != nil {
				return nil, &sing_tun.DialError{Family: ip.BitLen(), Cause: ctx.Err()}
			}
		}
		return nil, err
	}
}
