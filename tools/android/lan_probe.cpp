#include <algorithm>
#include <cstdlib>
#include <vector>
#include "overlay/bridge.h"
#include "node/MAC.hpp"
#include "node/Node.hpp"
#include "node/Topology.hpp"
#include "node/Switch.hpp"

// Keep the SDK's role and latency semantics. A preferred outbound path alone
// does not establish that a packet actually arrived over that path.
extern "C" size_t zt_read_peers(ZT_Node *handle, ZtPeerStatus *out, size_t capacity) {
    try {
        auto *node = reinterpret_cast<ZeroTier::Node *>(handle);
        auto *topology = node->RR->topology;
        const auto peers = topology->allPeers();
        std::vector<ZtPeerStatus> summaries;
        summaries.reserve(peers.size());
        for (const auto &entry : peers) {
            const auto &peer = entry.second;
            const auto latency = peer->latency(node->now());
            summaries.push_back({entry.first.toInt(), peer->flClashLastRx.load(std::memory_order_relaxed),
                                 static_cast<int>(topology->role(entry.first)),
                                 latency >= 0xffff ? -1 : static_cast<int>(latency)});
        }
        const auto count = std::min(capacity, summaries.size());
        std::partial_sort_copy(summaries.begin(), summaries.end(), out, out + count,
            [](const ZtPeerStatus &a, const ZtPeerStatus &b) {
                if (std::abs(a.last_rx) != std::abs(b.last_rx))
                    return std::abs(a.last_rx) > std::abs(b.last_rx);
                return a.id < b.id;
            });
        return summaries.size();
    } catch (...) {
        return 0;
    }
}

// The public path-lookup callback only runs when no direct path is usable.
// Use the pinned SDK's own HELLO and reply tracking for an explicit LAN check.
extern "C" bool zt_try_lan_peer(ZT_Node *handle, uint64_t id, const sockaddr_storage *endpoint) {
    try {
        auto *node = reinterpret_cast<ZeroTier::Node *>(handle);
        const ZeroTier::Address address(id);
        const ZeroTier::InetAddress target(*endpoint);
        if (!node->shouldUsePathForZeroTierTraffic(nullptr, address, -1, target)) return true;
        auto *topology = node->RR->topology;
        auto peer = topology->getPeer(nullptr, address);
        // In 1.16.2 a disk hit populates the table but returns an empty pointer.
        if (!peer) peer = topology->getPeer(nullptr, address);
        if (!peer) {
            node->RR->sw->requestWhois(nullptr, node->now(), address);
            return false;
        }
        peer->attemptToContactAt(nullptr, -1, target, node->now(), true);
    } catch (...) {
        // A stale hint must not interrupt normal discovery.
    }
    return true;
}

// Use authenticated SDK peer activity, including relayed traffic. Never
// invalidate a peer merely because the target application did not answer.
extern "C" int zt_check_peer(ZT_Node *handle, uint64_t network, uint64_t mac,
                             int64_t now, int64_t since, int stale) {
    try {
        auto *node = reinterpret_cast<ZeroTier::Node *>(handle);
        auto *topology = node->RR->topology;
        const ZeroTier::MAC dest(mac);
        const auto address = dest.toAddress(network);
        const bool mapped = mac && ZeroTier::MAC(address, network) == dest;
        const auto roots = topology->upstreamAddresses();
        int result = 0;
        for (const auto &entry : topology->allPeers()) {
            const auto &peer = entry.second;
            const auto received = peer->lastReceive();
            if (received > now - 30000) result |= 2;
            const bool target = mapped && entry.first == address;
            if (target && received >= since) {
                result |= 1;
                continue;
            }
            if (!target && std::find(roots.begin(), roots.end(), entry.first) == roots.end()) continue;
            auto path = peer->getAppropriatePath(now, false);
            if (!path) continue;
            if (target && stale && !path->alive(now)) {
                // Probe and retire this stale scope so the SDK can use a relay.
                peer->resetWithinScope(nullptr, path->ipScope(), path->address().ss_family, now);
            } else if (target || received < now - 5000) {
                peer->attemptToContactAt(nullptr, path->localSocket(), path->address(), now, true);
            }
        }
        return result;
    } catch (...) {
        return 2; // An inspection failure is not evidence of an outage.
    }
}
