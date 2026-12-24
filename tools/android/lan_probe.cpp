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

// Read exactly the upstream chosen by the SDK. Looking up readiness must
// not warm the cache or submit traffic on behalf of a stale hint.
extern "C" unsigned zt_sdk_hint(ZT_Node *handle, uint64_t network, uint64_t mac, uint64_t token, int arm) {
    auto *node = reinterpret_cast<ZeroTier::Node *>(handle);
    auto &trace = node->RR->sw->flClashHints;
    try {
        const auto address = ZeroTier::MAC(mac).toAddress(network);
        if (arm) {
            if (arm > 0) trace.begin(token, address.toInt());
            else trace.armed = 0;
            return 0;
        }
        unsigned state = trace.read(token);
        auto *topology = node->RR->topology;
        if (topology->getPeerNoCache(address)) state |= HintTrace::Identity;
        auto upstream = topology->getUpstreamPeer(network);
        if (upstream && upstream->getAppropriatePath(node->now(), false))
            state |= HintTrace::Upstream;
        return state;
    } catch (...) {
        trace.armed = 0;
        return 0;
    }
}

extern "C" unsigned zt_sdk_recovery(ZT_Node *handle, ZtRecovery *out) {
    auto &log = reinterpret_cast<ZeroTier::Node *>(handle)->RR->sw->flClashHints;
    const auto count = log.count;
    for (unsigned i=0; i<count; ++i) {
        const auto &e=log.events[i];
        out[i]={e.packet,e.at,e.trace,e.kind,e.family,e.route,e.upstream,e.result};
    }
    log.count=0;
    return count;
}

extern "C" void zt_sdk_watch(ZT_Node *handle, uint64_t network, uint64_t mac, unsigned trace, int64_t now) {
    auto &log = reinterpret_cast<ZeroTier::Node *>(handle)->RR->sw->flClashHints;
    try { log.watch(ZeroTier::MAC(mac).toAddress(network).toInt(), trace, now); } catch (...) {}
}

extern "C" uint16_t zt_sdk_offer(ZT_Node *handle, uint64_t network, uint64_t mac,
                                 unsigned trace, int64_t now, int v6, uint8_t *ip) {
    try {
        auto &log = reinterpret_cast<ZeroTier::Node *>(handle)->RR->sw->flClashHints;
        const auto *c = log.candidate(ZeroTier::MAC(mac).toAddress(network).toInt(), trace, now, v6 != 0);
        if (!c) return 0;
        std::memcpy(ip, c->ip, v6 ? 16 : 4);
        return c->port;
    } catch (...) { return 0; }
}

// Never install a route. Only a peer with a confirmed direct path may
// seed history. An old endpoint can receive only a normal SDK HELLO.
extern "C" int zt_sdk_public(ZT_Node *handle, uint64_t network, uint64_t mac, int64_t now,
                             const uint8_t *ip, unsigned length, uint16_t port, int probe) {
    try {
        auto *node = reinterpret_cast<ZeroTier::Node *>(handle);
        const ZeroTier::MAC dest(mac);
        const auto address = dest.toAddress(network);
        const ZeroTier::InetAddress endpoint(ip, length, port);
        if (!mac || !port || ZeroTier::MAC(address, network) != dest ||
            endpoint.ipScope() != ZeroTier::InetAddress::IP_SCOPE_GLOBAL) return 0;
        auto *topology = node->RR->topology;
        auto peer = topology->getPeerNoCache(address);
        if (!peer && probe) {
            peer = topology->getPeer(nullptr, address);
            if (!peer) peer = topology->getPeerNoCache(address);
            // Cache deserialization already tries stored paths. No explicit send.
            return -2;
        }
        if (!peer || topology->isUpstream(peer->identity())) return 0;
        if (!probe) return peer->flClashLastRx.load(std::memory_order_relaxed) == now &&
                           peer->flClashVerified(endpoint, now);
        if (!node->shouldUsePathForZeroTierTraffic(nullptr, address, -1, endpoint)) return 0;
        // sendHELLO runs synchronously on the serialized SDK loop.
        auto &trace = node->RR->sw->flClashHints;
        trace.helloSubmitted = false;
        peer->attemptToContactAt(nullptr, -1, endpoint, now, true);
        return trace.helloSubmitted ? 1 : -1;
    } catch (...) { return 0; }
}

// No topology insertion, probing or UI poll for passive observations.
extern "C" int64_t zt_peer_rx(ZT_Node *handle, uint64_t network, uint64_t mac) {
    try {
        const ZeroTier::MAC dest(mac);
        const auto address = dest.toAddress(network);
        if (!mac || ZeroTier::MAC(address, network) != dest) return 0;
        auto peer = reinterpret_cast<ZeroTier::Node *>(handle)->RR->topology->getPeerNoCache(address);
        if (peer) return peer->flClashLastRx.load(std::memory_order_relaxed);
    } catch (...) {}
    return 0;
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
            if (target) {
                result |= 4;
                const auto last = peer->flClashLastRx.load(std::memory_order_relaxed);
                if (last < 0 && -last > now - 30000) result |= 32;
                if (last > now - 30000) result |= 64;
            }
            if (target && received >= since) {
                result |= 1;
                continue;
            }
            if (!target && std::find(roots.begin(), roots.end(), entry.first) == roots.end()) continue;
            auto path = peer->getAppropriatePath(now, false);
            if (!path) continue;
            if (target) {
                result |= 8;
                const bool retired = peer->flClashCheckPath(path, since, now, stale != 0);
                if (retired) result |= 16;
                // Keep probing the old endpoint so it can qualify again.
                peer->attemptToContactAt(nullptr, path->localSocket(), path->address(), now, !retired);
            } else if (received < now - 5000) {
                peer->attemptToContactAt(nullptr, path->localSocket(), path->address(), now, true);
            }
        }
        return result;
    } catch (...) {
        return 128; // An inspection failure is not evidence of an outage.
    }
}
