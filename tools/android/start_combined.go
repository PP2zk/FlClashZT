//go:build android && cgo

package tun

import (
	"core/ztbridge"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	"golang.org/x/sys/unix"
)

func StartCombined(fd int, address, dns, snapshot string, protect func(int) bool, apps *sing_tun.AppRouter) (*sing_tun.Listener, *ztbridge.Split) {
	var settings struct {
		Networks           json.RawMessage `json:"networks"`
		TunRoutes          []netip.Prefix  `json:"tunRoutes"`
		BaseRoutes         []netip.Prefix  `json:"baseRoutes"`
		PublicIPv6         bool            `json:"publicIPv6"`
		ProxyAccessControl bool            `json:"proxyAccessControl"`
	}
	if err := json.Unmarshal([]byte(snapshot), &settings); err != nil {
		_ = unix.Close(fd)
		log.Errorln("Invalid combined VPN settings: %v", err)
		return nil, nil
	}
	apps.StartDiagnostics(constant.Path.HomeDir())
	apps.SetAccess(settings.ProxyAccessControl)
	networks, err := ztbridge.ParseNetworks(string(settings.Networks))
	if err != nil {
		_ = unix.Close(fd)
		log.Errorln("Invalid ZeroTier network configuration: %v", err)
		return nil, nil
	}
	if len(networks) == 0 && settings.PublicIPv6 {
		return Start(fd, "gvisor", address, dns, snapshot, apps), nil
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
	listener := Start(proxyFD, "gvisor", address, dns, snapshot, apps)
	if listener == nil {
		split.Close()
		return nil, nil
	}
	return listener, split
}
