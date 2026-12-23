//go:build android && cgo

package tun

import (
	"core/ztbridge"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/metacubex/gvisor/pkg/tcpip/link/fdbased"
	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"golang.org/x/sys/unix"
)

// sing-tun initializes the Android fd reader with one 65535-byte view.
// Keep its capacity and let readv retain the unused tail for small packets.
// Configure once after sing-tun initialization, before any listener starts.
func init() {
	if len(fdbased.BufConfig) == 1 && fdbased.BufConfig[0] == 65535 {
		fdbased.BufConfig = []int{2048, 65535 - 2048}
	}
}

func StartCombined(fd int, stack, address, dns, snapshot string, protect func(int) bool, apps *sing_tun.AppRouter) (*sing_tun.Listener, *ztbridge.Split) {
	var settings struct {
		Networks           json.RawMessage `json:"networks"`
		TunRoutes          []netip.Prefix  `json:"tunRoutes"`
		BaseRoutes         []netip.Prefix  `json:"baseRoutes"`
		TunIPv6            bool            `json:"tunIPv6"`
		PublicIPv6         bool            `json:"publicIPv6"`
		ProxyAccessControl bool            `json:"proxyAccessControl"`
	}
	if err := json.Unmarshal([]byte(snapshot), &settings); err != nil {
		_ = unix.Close(fd)
		log.Errorln("Invalid combined VPN settings: %v", err)
		return nil, nil
	}
	apps.StartDiagnostics(constant.Path.HomeDir())
	go apps.MonitorCore()
	apps.SetAccess(settings.ProxyAccessControl)
	networks, err := ztbridge.ParseNetworks(string(settings.Networks))
	if err != nil {
		_ = unix.Close(fd)
		log.Errorln("Invalid ZeroTier network configuration: %v", err)
		return nil, nil
	}
	// System and Mixed bind TCP listeners to both configured addresses.
	// The virtual IPv6 address may appear later on a replacement TUN.
	if !settings.TunIPv6 && !settings.PublicIPv6 && (strings.EqualFold(stack, "system") || strings.EqualFold(stack, "mixed")) {
		log.Warnln("TUN: %s requires a local IPv6 listener, using Mips for this dual-stack session", stack)
		stack = "mips"
	}
	if len(networks) == 0 && settings.PublicIPv6 {
		return Start(fd, stack, address, dns, snapshot, apps), nil
	}
	var ipv4, ipv6 netip.Addr
	for _, addr := range strings.Split(address, ",") {
		prefix, err := netip.ParsePrefix(addr)
		if err != nil {
			_ = unix.Close(fd)
			log.Errorln("Invalid combined TUN prefix: %s", addr)
			return nil, nil
		}
		if prefix.Addr().Is4() {
			ipv4 = prefix.Addr()
		} else {
			ipv6 = prefix.Addr()
		}
	}
	split, proxyFD, err := ztbridge.Attach(fd, ipv4, ipv6, constant.Path.HomeDir(), protect, networks, settings.TunRoutes, settings.BaseRoutes)
	if err != nil {
		log.Errorln("Combined VPN: %v", err)
		return nil, nil
	}
	listener := Start(proxyFD, stack, address, dns, snapshot, apps)
	if listener == nil {
		split.Close()
		return nil, nil
	}
	return listener, split
}
