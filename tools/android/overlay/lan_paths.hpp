#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// One batch per registration or port recheck. A fresh direct LAN path
// in either family is sufficient. Sending HELLO alone proves nothing.
struct LanProbes {
    uint64_t started = 0;
    unsigned remaining = 0;
    std::set<uint64_t> pending;

    void begin(uint64_t now) {
        started = now;
        remaining = 3;
        pending.clear();
    }

    void received(uint64_t peer, uint64_t lastReceive) {
        if (lastReceive > started) pending.erase(peer);
    }

    template<class Probe> void retry(Probe probe) {
        if (!remaining || pending.empty()) return;
        --remaining;
        for (auto peer : pending) probe(peer);
        if (!remaining) pending.clear();
    }
};

struct LocalPrefix {
    sockaddr_storage endpoint;
    unsigned bits;
};

struct KnownPath {
    LocalPrefix local;
    sockaddr_storage remote;
};

struct ZtKnownPaths {
    std::map<uint64_t, std::array<KnownPath, 2>> peers;
    std::string scope, saved;
};

static void *writable_address(sockaddr_storage &address) {
    if (address.ss_family == AF_INET) return &reinterpret_cast<sockaddr_in &>(address).sin_addr;
    return &reinterpret_cast<sockaddr_in6 &>(address).sin6_addr;
}

static const uint8_t *address_bytes(const sockaddr_storage &address) {
    if (address.ss_family == AF_INET) {
        return reinterpret_cast<const uint8_t *>(&reinterpret_cast<const sockaddr_in &>(address).sin_addr);
    }
    return reinterpret_cast<const uint8_t *>(&reinterpret_cast<const sockaddr_in6 &>(address).sin6_addr);
}

static bool on_link(const LocalPrefix &local, const sockaddr_storage &remote) {
    if (local.endpoint.ss_family != remote.ss_family || local.bits == 0 ||
        local.bits > (remote.ss_family == AF_INET ? 32u : 128u)) return false;
    const auto *ours = address_bytes(local.endpoint);
    const auto *theirs = address_bytes(remote);
    const unsigned bytes = local.bits / 8;
    const unsigned tail = local.bits % 8;
    return std::memcmp(ours, theirs, bytes) == 0 &&
        (tail == 0 || ((ours[bytes] ^ theirs[bytes]) >> (8 - tail)) == 0);
}

static bool local_address_present(const std::vector<LocalPrefix> &prefixes, const LocalPrefix &previous) {
    for (const auto &local : prefixes) {
        if (local.endpoint.ss_family == previous.endpoint.ss_family && local.bits == previous.bits
            && std::memcmp(address_bytes(local.endpoint), address_bytes(previous.endpoint),
                           local.endpoint.ss_family == AF_INET ? 4 : 16) == 0) return true;
    }
    return false;
}

static int match_path(const ZtKnownPaths &cache, const std::vector<LocalPrefix> &prefixes,
                      uint64_t peer, int family, sockaddr_storage *result) {
    const auto found = cache.peers.find(peer);
    if (found == cache.peers.end()) return 0;
    for (const auto &path : found->second) {
        if (path.remote.ss_family != AF_UNSPEC && (family == -1 || path.remote.ss_family == family)
            && local_address_present(prefixes, path.local)) {
            *result = path.remote;
            return 1;
        }
    }
    return 0;
}

static std::string encode_paths(const ZtKnownPaths &cache) {
    std::ostringstream output;
    output << cache.scope << '\n';
    unsigned count = 0;
    for (const auto &entry : cache.peers) {
        for (const auto &path : entry.second) {
            if (!path.remote.ss_family || count >= 512) continue;
            const int af = path.remote.ss_family;
            char local[INET6_ADDRSTRLEN], remote[INET6_ADDRSTRLEN];
            if (!inet_ntop(af, address_bytes(path.local.endpoint), local, sizeof(local)) ||
                !inet_ntop(af, address_bytes(path.remote), remote, sizeof(remote))) continue;
            const auto port = af == AF_INET
                ? reinterpret_cast<const sockaddr_in &>(path.remote).sin_port
                : reinterpret_cast<const sockaddr_in6 &>(path.remote).sin6_port;
            output << entry.first << ' ' << local << ' ' << path.local.bits << ' '
                   << remote << ' ' << ntohs(port) << '\n';
            ++count;
        }
    }
    output << "end " << count << '\n';
    return output.str();
}

static bool restore_paths(ZtKnownPaths &cache, const std::string &data) {
    std::istringstream input(data);
    std::string scope, local, remote;
    if (!std::getline(input, scope) || scope != cache.scope) return false;
    ZtKnownPaths next;
    next.scope = scope;
    uint64_t peer;
    unsigned bits, port;
    while (input >> peer >> local >> bits >> remote >> port) {
        if (!peer || peer >= (1ULL << 40) || !port || port > 65535) return false;
        const int af = local.find(':') == std::string::npos ? AF_INET : AF_INET6;
        KnownPath path{};
        path.local.bits = bits;
        path.local.endpoint.ss_family = path.remote.ss_family = af;
        if (inet_pton(af, local.c_str(), writable_address(path.local.endpoint)) != 1 ||
            inet_pton(af, remote.c_str(), writable_address(path.remote)) != 1 ||
            !on_link(path.local, path.remote)) return false;
        if (af == AF_INET) reinterpret_cast<sockaddr_in &>(path.remote).sin_port = htons(port);
        else reinterpret_cast<sockaddr_in6 &>(path.remote).sin6_port = htons(port);
        next.peers[peer][af == AF_INET ? 0 : 1] = path;
    }
    // Require a complete canonical snapshot, including its record count.
    if (encode_paths(next) != data) return false;
    next.saved = data;
    cache = std::move(next);
    return true;
}
