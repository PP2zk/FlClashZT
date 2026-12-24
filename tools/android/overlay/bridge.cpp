//go:build android && cgo

#include "bridge.h"
#include "ZeroTierOne.h"

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <set>
#include <string>
#include <sys/socket.h>
#include <unordered_map>
#include <unistd.h>
#include <vector>
#include "lan_paths.hpp"

struct Frame {
    uint64_t network;
    uint64_t source;
    unsigned type;
    std::vector<uint8_t> body;
};

struct ZtBridge {
    ~ZtBridge() { if (node) ZT_Node_delete(node); }
    ZT_Node *node = nullptr;
    std::string dir;
    int fd4 = -1;
    int fd6 = -1;
    int64_t deadline = 0;
    bool fault = false;
    std::unordered_map<uint64_t, ZT_VirtualNetworkConfig> networks;
    std::deque<Frame> frames;
    ZtKnownPaths *known_paths = nullptr;
    std::vector<LocalPrefix> local_prefixes;
    uint64_t revision = 1;
    LanProbes probes;
};

static std::string state_path(ZtBridge *bridge, ZT_StateObjectType type, const uint64_t id[2]) {
    if (type == ZT_STATE_OBJECT_IDENTITY_SECRET) return bridge->dir + "/identity.secret";
    if (type == ZT_STATE_OBJECT_IDENTITY_PUBLIC) return bridge->dir + "/identity.public";
    if (type == ZT_STATE_OBJECT_PLANET) return bridge->dir + "/planet";
    char name[80];
    std::snprintf(name, sizeof(name), "/%d-%016llx", type, static_cast<unsigned long long>(id[0]));
    return bridge->dir + name;
}

static int get_state(ZT_Node *, void *user, void *, ZT_StateObjectType type,
                     const uint64_t id[2], void *out, unsigned capacity) {
    auto *bridge = static_cast<ZtBridge *>(user);
    FILE *file = std::fopen(state_path(bridge, type, id).c_str(), "rb");
    if (!file) {
        if (errno != ENOENT) bridge->fault = true;
        return -1;
    }
    const size_t count = std::fread(out, 1, capacity, file);
    const bool valid = std::fgetc(file) == EOF && !std::ferror(file);
    std::fclose(file);
    if (!valid) bridge->fault = true;
    return valid ? static_cast<int>(count) : -1;
}

static bool atomic_write(const std::string &path, const void *data, size_t size) {
    auto temp = path + ".XXXXXX";
    int fd = mkstemp(&temp[0]);
    if (fd < 0) {
        return false;
    }
    FILE *file = fdopen(fd, "wb");
    bool ok = file && std::fwrite(data, 1, size, file) == static_cast<size_t>(size)
        && std::fflush(file) == 0 && fsync(fd) == 0;
    if ((file ? std::fclose(file) : close(fd)) != 0) ok = false;
    if (!ok || std::rename(temp.c_str(), path.c_str()) != 0) {
        unlink(temp.c_str());
        return false;
    }
    return true;
}

static void put_state(ZT_Node *, void *user, void *, ZT_StateObjectType type,
                      const uint64_t id[2], const void *data, int size) {
    auto *bridge = static_cast<ZtBridge *>(user);
    if (bridge->fault) return;
    const auto path = state_path(bridge, type, id);
    if (size < 0) {
        if (unlink(path.c_str()) != 0 && errno != ENOENT) bridge->fault = true;
        return;
    }
    if (!atomic_write(path, data, size)) bridge->fault = true;
}

static int send_wire(ZT_Node *, void *user, void *, int64_t,
                     const sockaddr_storage *address, const void *data, unsigned size, unsigned) {
    auto *bridge = static_cast<ZtBridge *>(user);
    if (address->ss_family != AF_INET && address->ss_family != AF_INET6) return -1;
    const bool ipv4 = address->ss_family == AF_INET;
    const int fd = ipv4 ? bridge->fd4 : bridge->fd6;
    const auto length = ipv4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    return sendto(fd, data, size, MSG_DONTWAIT, reinterpret_cast<const sockaddr *>(address), length)
        == static_cast<ssize_t>(size) ? 0 : -1;
}

static void receive_frame(ZT_Node *, void *user, void *, uint64_t network, void **,
                          uint64_t source, uint64_t, unsigned type, unsigned vlan,
                          const void *data, unsigned size) {
    auto *bridge = static_cast<ZtBridge *>(user);
    if (bridge->networks.find(network) == bridge->networks.end() || vlan != 0
        || (type != 0x0800 && type != 0x0806 && type != 0x86dd)
        || size == 0 || size > 10000 || bridge->frames.size() >= 128) return;
    const auto *bytes = static_cast<const uint8_t *>(data);
    bridge->frames.push_back({network, source, type, {bytes, bytes + size}});
}

static int configure(ZT_Node *, void *user, void *, uint64_t network, void **,
                     ZT_VirtualNetworkConfigOperation op, const ZT_VirtualNetworkConfig *config) {
    auto *bridge = static_cast<ZtBridge *>(user);
    auto entry = bridge->networks.find(network);
    if (entry == bridge->networks.end()) return -1;
    ++bridge->revision;
    if (config && (op == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_UP
                   || op == ZT_VIRTUAL_NETWORK_CONFIG_OPERATION_CONFIG_UPDATE)) {
        entry->second = *config;
    } else {
        entry->second = {};
    }
    return 0;
}

static void on_event(ZT_Node *, void *, void *, ZT_Event, const void *) {}

static int lookup_path(ZT_Node *, void *user, void *, uint64_t peer, int family, sockaddr_storage *result) {
    const auto &bridge = *static_cast<const ZtBridge *>(user);
    return match_path(*bridge.known_paths, bridge.local_prefixes, peer, family, result);
}

ZtKnownPaths *zt_open_known_paths() { return new ZtKnownPaths; }
void zt_close_known_paths(ZtKnownPaths *paths) { delete paths; }

ZtBridge *zt_open(const char *dir, int fd4, int fd6, int64_t now, ZtKnownPaths *paths) {
    std::unique_ptr<ZtBridge> bridge(new ZtBridge);
    bridge->dir = dir;
    bridge->fd4 = fd4;
    bridge->fd6 = fd6;
    bridge->known_paths = paths;
    ZT_Node_Callbacks callbacks{};
    callbacks.statePutFunction = put_state;
    callbacks.stateGetFunction = get_state;
    callbacks.wirePacketSendFunction = send_wire;
    callbacks.virtualNetworkFrameFunction = receive_frame;
    callbacks.virtualNetworkConfigFunction = configure;
    callbacks.pathLookupFunction = lookup_path;
    callbacks.eventCallback = on_event;
    ZT_Node_Config options{};
    if (ZT_Node_new(&bridge->node, &options, bridge.get(), nullptr, &callbacks, now) != ZT_RESULT_OK
        || bridge->fault) return nullptr;
    return bridge.release();
}

int zt_join(ZtBridge *bridge, uint64_t network) {
    bridge->networks.try_emplace(network);
    if (ZT_Node_join(bridge->node, network, nullptr, nullptr) == ZT_RESULT_OK && !bridge->fault) return 1;
    bridge->networks.erase(network);
    return 0;
}

uint64_t zt_address(ZtBridge *bridge) { return ZT_Node_address(bridge->node); }
int zt_fault(ZtBridge *bridge) { return bridge->fault; }
uint64_t zt_revision(ZtBridge *bridge) { return bridge->revision; }

int zt_online(ZtBridge *bridge) {
    ZT_NodeStatus status{};
    ZT_Node_status(bridge->node, &status);
    return status.online;
}

int zt_network_status(ZtBridge *bridge, uint64_t network, char *name, size_t capacity) {
    const auto entry = bridge->networks.find(network);
    if (entry == bridge->networks.end()) return -1;
    const auto &config = entry->second;
    std::snprintf(name, capacity, "%.*s", static_cast<int>(sizeof(config.name)), config.name);
    return config.status;
}

extern "C" size_t zt_read_peers(ZT_Node *, ZtPeerStatus *, size_t);
size_t zt_peer_status(ZtBridge *bridge, ZtPeerStatus *peers, size_t capacity) {
    return zt_read_peers(bridge->node, peers, capacity);
}

// Called after all joins, before the first underlay callback. The same cache
// object survives socket changes within a VPN session.
void zt_load_paths(ZtBridge *bridge) {
    auto &cache = *bridge->known_paths;
    if (!cache.scope.empty()) return;
    std::set<uint64_t> networks;
    for (const auto &entry : bridge->networks) networks.insert(entry.first);
    cache.scope = "lan-v1 " + std::to_string(zt_address(bridge));
    for (auto id : networks) cache.scope += " " + std::to_string(id);
    FILE *file = std::fopen((bridge->dir + "/lan-paths").c_str(), "rb");
    if (!file) return;
    std::string data(65537, 0);
    data.resize(std::fread(data.data(), 1, data.size(), file));
    if (!std::ferror(file) && data.size() <= 65536) restore_paths(cache, data);
    std::fclose(file);
}

static void zt_snapshot_paths(ZtBridge *bridge) {
    if (bridge->local_prefixes.empty()) return;
    auto &cache = *bridge->known_paths;
    auto *peers = ZT_Node_peers(bridge->node);
    if (!peers) return;
    for (unsigned long i = 0; i < peers->peerCount; ++i) {
        const auto &peer = peers->peers[i];
        if (peer.role != ZT_PEER_ROLE_LEAF) continue;
        uint64_t newest[2]{};
        for (unsigned j = 0; j < peer.pathCount; ++j) {
            const auto &path = peer.paths[j];
            const unsigned slot = path.address.ss_family == AF_INET ? 0 : 1;
            if (path.expired || path.lastReceive <= newest[slot]) continue;
            for (const auto &local : bridge->local_prefixes) {
                if (on_link(local, path.address)) {
                    bridge->probes.received(peer.address, path.lastReceive);
                    cache.peers[peer.address][slot] = {local, path.address};
                    newest[slot] = path.lastReceive;
                    break;
                }
            }
        }
    }
    ZT_Node_freeQueryResult(bridge->node, peers);
    if (cache.peers.empty()) return;
    auto data = encode_paths(cache);
    if (data != cache.saved && atomic_write(bridge->dir + "/lan-paths", data.data(), data.size()))
        cache.saved = std::move(data);
}

void zt_close(ZtBridge *bridge) {
    zt_snapshot_paths(bridge);
    delete bridge;
}

void zt_clear_local_addresses(ZtBridge *bridge) {
    zt_snapshot_paths(bridge);
    bridge->probes = {};
    bridge->local_prefixes.clear();
    ZT_Node_clearLocalInterfaceAddresses(bridge->node);
}

int zt_add_local_address(ZtBridge *bridge, const uint8_t *address, int family, unsigned prefix_bits) {
    sockaddr_storage endpoint{};
    socklen_t length = sizeof(endpoint);
    const int fd = family == 4 ? bridge->fd4 : bridge->fd6;
    if (fd < 0 || getsockname(fd, reinterpret_cast<sockaddr *>(&endpoint), &length) != 0) return 0;
    if (family == 4) {
        auto *v4 = reinterpret_cast<sockaddr_in *>(&endpoint);
        std::memcpy(&v4->sin_addr, address, 4);
    } else {
        auto *v6 = reinterpret_cast<sockaddr_in6 *>(&endpoint);
        std::memcpy(&v6->sin6_addr, address, 16);
    }
    if (!ZT_Node_addLocalInterfaceAddress(bridge->node, &endpoint)) return 0;
    bridge->local_prefixes.push_back({endpoint, prefix_bits});
    return 1;
}

extern "C" bool zt_try_lan_peer(ZT_Node *, uint64_t, const sockaddr_storage *);

static bool probe_peer(ZtBridge *bridge, uint64_t peer) {
    bool found = false;
    for (int family : {AF_INET, AF_INET6}) {
        sockaddr_storage candidate{};
        if (!lookup_path(nullptr, bridge, nullptr, peer, family, &candidate)) continue;
        found = true;
        if (!zt_try_lan_peer(bridge->node, peer, &candidate)) break; // WHOIS covers both families.
    }
    return found;
}

void zt_probe_known_paths(ZtBridge *bridge, int64_t now) {
    bridge->probes.begin(now);
    for (const auto &entry : bridge->known_paths->peers) {
        if (probe_peer(bridge, entry.first)) bridge->probes.pending.insert(entry.first);
    }
}

void zt_refresh_paths(ZtBridge *bridge) {
    zt_snapshot_paths(bridge);
    bridge->probes.retry([bridge](uint64_t peer) { probe_peer(bridge, peer); });
}

void zt_subscribe(ZtBridge *bridge, uint64_t network, uint64_t mac, uint32_t adi, int subscribe) {
    if (subscribe) {
        ZT_Node_multicastSubscribe(bridge->node, nullptr, network, mac, adi);
    } else {
        ZT_Node_multicastUnsubscribe(bridge->node, network, mac, adi);
    }
}

extern "C" unsigned zt_sdk_recovery(ZT_Node *, ZtRecovery *);
extern "C" void zt_sdk_watch(ZT_Node *, uint64_t, uint64_t, unsigned, int64_t);
extern "C" int zt_sdk_public(ZT_Node *, uint64_t, uint64_t, int64_t, const uint8_t *, unsigned, uint16_t, int);

unsigned zt_read_recovery(ZtBridge *b, ZtRecovery *out) { return zt_sdk_recovery(b->node, out); }
void zt_watch_peer(ZtBridge *b, uint64_t network, uint64_t mac, unsigned trace, int64_t now) {
    zt_sdk_watch(b->node, network, mac, trace, now);
}
extern "C" uint16_t zt_sdk_offer(ZT_Node *, uint64_t, uint64_t, unsigned, int64_t, int, uint8_t *);
uint16_t zt_offer(ZtBridge *b, uint64_t network, uint64_t mac, unsigned trace,
                  int64_t now, int v6, uint8_t *ip) {
    return zt_sdk_offer(b->node, network, mac, trace, now, v6, ip);
}
int zt_public_endpoint(ZtBridge *b, uint64_t network, uint64_t mac, int64_t now,
                       const uint8_t *ip, unsigned length, uint16_t port, int probe) {
    const auto it = b->networks.find(network);
    if (it == b->networks.end() || it->second.status != ZT_NETWORK_STATUS_OK ||
        (length == 4 ? b->fd4 : b->fd6) < 0) return 0;
    return zt_sdk_public(b->node, network, mac, now, ip, length, port, probe);
}

void zt_tick(ZtBridge *bridge, int64_t now) {
    ZT_Node_processBackgroundTasks(bridge->node, nullptr, now, &bridge->deadline);
}

int64_t zt_deadline(ZtBridge *bridge) { return bridge->deadline; }

void zt_receive(ZtBridge *bridge, int64_t now, const uint8_t *address,
                int family, uint16_t port, uint32_t scope, const void *data, size_t length) {
    sockaddr_storage storage{};
    if (family == 4) {
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(port);
        std::memcpy(&endpoint.sin_addr, address, 4);
        std::memcpy(&storage, &endpoint, sizeof(endpoint));
    } else {
        sockaddr_in6 endpoint{};
        endpoint.sin6_family = AF_INET6;
        endpoint.sin6_port = htons(port);
        endpoint.sin6_scope_id = scope;
        std::memcpy(&endpoint.sin6_addr, address, 16);
        std::memcpy(&storage, &endpoint, sizeof(endpoint));
    }
    ZT_Node_processWirePacket(bridge->node, nullptr, now, family, &storage, data, length, &bridge->deadline);
}

void zt_send_frame(ZtBridge *bridge, int64_t now, uint64_t network, uint64_t target, unsigned type,
                   const void *data, size_t length) {
    const auto entry = bridge->networks.find(network);
    if (entry == bridge->networks.end() || entry->second.status != ZT_NETWORK_STATUS_OK) return;
    ZT_Node_processVirtualNetworkFrame(bridge->node, nullptr, now, network,
        entry->second.mac, target, type, 0, data, length, &bridge->deadline);
}

extern "C" unsigned zt_sdk_hint(ZT_Node *, uint64_t network, uint64_t mac, uint64_t token, int arm);

unsigned zt_hint_state(ZtBridge *b, uint64_t network, uint64_t mac, uint64_t token) {
    return zt_sdk_hint(b->node, network, mac, token, 0);
}

void zt_send_hint(ZtBridge *b, int64_t now, uint64_t network, uint64_t mac, unsigned type,
                  const void *data, size_t length, uint64_t token) {
    zt_sdk_hint(b->node, network, mac, token, 1);
    zt_send_frame(b, now, network, mac, type, data, length);
    zt_sdk_hint(b->node, network, mac, token, -1);
}

int zt_pop_frame(ZtBridge *bridge, uint64_t *network, uint64_t *source, unsigned *type, void *data, size_t capacity) {
    if (bridge->frames.empty()) return 0;
    auto frame = std::move(bridge->frames.front());
    bridge->frames.pop_front();
    if (capacity < frame.body.size()) return -1;
    *network = frame.network;
    *source = frame.source;
    *type = frame.type;
    std::memcpy(data, frame.body.data(), frame.body.size());
    return static_cast<int>(frame.body.size());
}

static ZtIP read_address(const sockaddr_storage &storage) {
    ZtIP result{};
    if (storage.ss_family == AF_INET) {
        const auto &addr = reinterpret_cast<const sockaddr_in &>(storage);
        const unsigned bits = ntohs(addr.sin_port);
        if (bits > 32) return result;
        result.family = 4;
        result.bits = bits;
        std::memcpy(result.bytes, &addr.sin_addr, 4);
    } else if (storage.ss_family == AF_INET6) {
        const auto &addr = reinterpret_cast<const sockaddr_in6 &>(storage);
        const unsigned bits = ntohs(addr.sin6_port);
        if (bits > 128) return result;
        result.family = 6;
        result.bits = bits;
        std::memcpy(result.bytes, &addr.sin6_addr, 16);
    }
    return result;
}

int zt_network_config(ZtBridge *bridge, uint64_t network, ZtIP *assigned, int *address_count,
                      uint64_t *mac, int *mtu, ZtRoute *routes) {
    static_assert(ZT_BRIDGE_MAX_ADDRS >= ZT_MAX_ZT_ASSIGNED_ADDRESSES);
    static_assert(ZT_BRIDGE_MAX_ROUTES >= ZT_MAX_NETWORK_ROUTES + ZT_MAX_ZT_ASSIGNED_ADDRESSES);
    const auto entry = bridge->networks.find(network);
    if (entry == bridge->networks.end() || entry->second.status != ZT_NETWORK_STATUS_OK) return -1;
    const auto &config = entry->second;
    *mac = config.mac;
    *mtu = config.mtu;
    int count = 0;
    for (unsigned i = 0; i < config.routeCount; ++i) {
        const auto &route = config.routes[i];
        const auto target = read_address(route.target);
        if (target.family == 0 || target.bits == 0) continue;
        const auto via = read_address(route.via);
        if (route.via.ss_family != AF_UNSPEC && via.family != target.family) continue;
        routes[count++] = {target, via};
    }
    // ZeroTier lists connected prefixes in assignedAddresses, separately from routes[].
    for (unsigned i = 0; i < config.assignedAddressCount; ++i) {
        const auto addr = read_address(config.assignedAddresses[i]);
        if (addr.family == 0) continue;
        assigned[(*address_count)++] = addr;
        if (addr.bits > 0) routes[count++] = {addr, {}};
    }
    return count;
}

extern "C" int64_t zt_peer_rx(ZT_Node *, uint64_t, uint64_t);
int64_t zt_peer_last_rx(ZtBridge *bridge, uint64_t network, uint64_t mac) {
    return zt_peer_rx(bridge->node, network, mac);
}

extern "C" int zt_check_peer(ZT_Node *, uint64_t, uint64_t, int64_t, int64_t, int);
int zt_check_paths(ZtBridge *bridge, uint64_t network, uint64_t mac, int64_t now, int64_t since, int stale) {
    return zt_check_peer(bridge->node, network, mac, now, since, stale);
}
