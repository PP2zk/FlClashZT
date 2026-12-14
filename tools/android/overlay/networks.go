package ztbridge

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

var tunPrefixes = []netip.Prefix{
	netip.MustParsePrefix("172.19.0.0/30"),
	netip.MustParsePrefix("fdfe:dcba:9876::/126"),
}

// Private and pseudo-private ranges allowed by ZeroTier's managed-route
// policy with allowGlobal disabled. A route must fit entirely in one range.
var managedScopes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("6.0.0.0/8"),
	netip.MustParsePrefix("11.0.0.0/8"),
	netip.MustParsePrefix("21.0.0.0/8"),
	netip.MustParsePrefix("22.0.0.0/8"),
	netip.MustParsePrefix("25.0.0.0/8"),
	netip.MustParsePrefix("26.0.0.0/8"),
	netip.MustParsePrefix("28.0.0.0/8"),
	netip.MustParsePrefix("29.0.0.0/8"),
	netip.MustParsePrefix("30.0.0.0/8"),
	netip.MustParsePrefix("51.0.0.0/8"),
	netip.MustParsePrefix("55.0.0.0/8"),
	netip.MustParsePrefix("56.0.0.0/8"),
	netip.MustParsePrefix("240.0.0.0/5"),
	netip.MustParsePrefix("248.0.0.0/6"),
	netip.MustParsePrefix("252.0.0.0/7"),
	netip.MustParsePrefix("254.0.0.0/8"),
}

func containsPrefix(allowed, route netip.Prefix) bool {
	return route.Bits() >= allowed.Bits() && allowed.Contains(route.Addr())
}

func isTunAddress(addr netip.Addr) bool {
	return slices.ContainsFunc(tunPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
}

func usableRoute(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	return prefix.Bits() > 0 && !addr.Is4In6() && !addr.IsUnspecified() &&
		!addr.IsLoopback() && !addr.IsMulticast() && !addr.IsLinkLocalUnicast() &&
		!slices.ContainsFunc(tunPrefixes, func(tun netip.Prefix) bool { return containsPrefix(tun, prefix) })
}

func managedRoute(prefix netip.Prefix) bool {
	if !usableRoute(prefix) {
		return false
	}
	return slices.ContainsFunc(managedScopes, func(allowed netip.Prefix) bool { return containsPrefix(allowed, prefix) })
}

type routingTable struct {
	networks []networkConfig
	prefixes []netip.Prefix
	json     string
}

func newRoutingTable(networks []networkConfig) *routingTable {
	seen := make(map[netip.Prefix]bool)
	var prefixes []netip.Prefix
	for _, network := range networks {
		for _, prefix := range network.routes {
			if !seen[prefix] {
				seen[prefix] = true
				prefixes = append(prefixes, prefix)
			}
		}
	}
	slices.SortFunc(prefixes, netip.Prefix.Compare)
	labels := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		labels = append(labels, prefix.String())
	}
	encoded, _ := json.Marshal(labels)
	return &routingTable{networks: networks, prefixes: prefixes, json: string(encoded)}
}

// The last accepted routes stay guarded while a network is unavailable.
// A successful but empty configuration withdraws its old routes.
func applyManagedRoutes(current, seeds []networkConfig, lookup func(uint64) ([]route, bool)) []networkConfig {
	var next []networkConfig
	for index, seed := range seeds {
		routes, ready := lookup(seed.id)
		if !ready {
			continue
		}
		var prefixes []netip.Prefix
		for _, route := range routes {
			prefix := route.prefix
			if managedRoute(prefix) {
				prefixes = append(prefixes, prefix)
				continue
			}
			if prefix.Bits() <= 0 {
				continue
			}
			// Legacy seeds opt into only the part of a public route that
			// the user explicitly declared.
			for _, allowed := range seed.routes {
				if !allowed.Overlaps(prefix) {
					continue
				}
				covered := allowed
				if prefix.Bits() > allowed.Bits() {
					covered = prefix
				}
				if usableRoute(covered) {
					prefixes = append(prefixes, covered)
				}
			}
		}
		slices.SortFunc(prefixes, netip.Prefix.Compare)
		prefixes = slices.Compact(prefixes)
		if slices.Equal(prefixes, current[index].routes) {
			continue
		}
		if next == nil {
			next = slices.Clone(current)
		}
		next[index].routes = prefixes
	}
	return next
}

// ParseNetworks reads the same canonical snapshot that created the Android TUN.
func ParseNetworks(snapshot string) ([]networkConfig, error) {
	var entries []struct {
		ID     string   `json:"id"`
		Routes []string `json:"routes"`
	}
	if err := json.Unmarshal([]byte(snapshot), &entries); err != nil {
		return nil, err
	}
	networks := make([]networkConfig, 0, len(entries))
	for _, entry := range entries {
		id, err := strconv.ParseUint(entry.ID, 16, 64)
		if err != nil || id == 0 || len(entry.ID) != 16 {
			return nil, fmt.Errorf("invalid ZeroTier network ID %q", entry.ID)
		}
		config := networkConfig{id: id}
		for _, value := range entry.Routes {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, err
			}
			config.routes = append(config.routes, prefix.Masked())
		}
		networks = append(networks, config)
	}
	return networks, nil
}
