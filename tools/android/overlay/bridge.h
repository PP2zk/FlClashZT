#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ZtBridge ZtBridge;
typedef struct ZtKnownPaths ZtKnownPaths;
enum { ZT_BRIDGE_MAX_ADDRS = 32, ZT_BRIDGE_MAX_ROUTES = 160 };
typedef struct {
    uint8_t bytes[16];
    uint8_t family;
    uint8_t bits;
} ZtIP;
typedef struct {
    ZtIP target;
    ZtIP via;
} ZtRoute;
typedef struct {
    uint64_t id;
    int64_t last_rx;
    int role;
    int latency;
} ZtPeerStatus;

ZtKnownPaths *zt_open_known_paths(void);
void zt_close_known_paths(ZtKnownPaths *paths);
ZtBridge *zt_open(const char *dir, int fd4, int fd6, int64_t now, ZtKnownPaths *paths);
int zt_join(ZtBridge *bridge, uint64_t network);
void zt_load_paths(ZtBridge *bridge);
void zt_refresh_paths(ZtBridge *bridge);
void zt_close(ZtBridge *bridge);
uint64_t zt_address(ZtBridge *bridge);
int zt_online(ZtBridge *bridge);
int zt_network_status(ZtBridge *bridge, uint64_t network, char *name, size_t capacity);
size_t zt_peer_status(ZtBridge *bridge, ZtPeerStatus *peers, size_t capacity);
int zt_fault(ZtBridge *bridge);
uint64_t zt_revision(ZtBridge *bridge);
void zt_clear_local_addresses(ZtBridge *bridge);
int zt_add_local_address(ZtBridge *bridge, const uint8_t *address, int family, unsigned prefix_bits);
void zt_probe_known_paths(ZtBridge *bridge, int64_t now);
void zt_subscribe(ZtBridge *bridge, uint64_t network, uint64_t mac, uint32_t adi, int subscribe);
unsigned zt_hint_state(ZtBridge *, uint64_t network, uint64_t mac, uint64_t token);
void zt_send_hint(ZtBridge *, int64_t now, uint64_t network, uint64_t mac, unsigned type,
                  const void *data, size_t length, uint64_t token);
int64_t zt_peer_last_rx(ZtBridge *bridge, uint64_t network, uint64_t mac);
int zt_check_paths(ZtBridge *bridge, uint64_t network, uint64_t mac, int64_t now, int64_t since, int stale);
typedef struct {
    uint64_t packet;
    int64_t at;
    unsigned trace, kind, family, route, upstream, result;
} ZtRecovery;
unsigned zt_read_recovery(ZtBridge *, ZtRecovery *out);
void zt_watch_peer(ZtBridge *, uint64_t network, uint64_t mac, unsigned trace, int64_t now);
uint16_t zt_offer(ZtBridge *, uint64_t network, uint64_t mac, unsigned trace,
                  int64_t now, int v6, uint8_t *ip);
// 1 = verified or locally submitted, 0 = skipped, -1 = send failed, -2 = SDK lookup.
int zt_public_endpoint(ZtBridge *, uint64_t network, uint64_t mac, int64_t now,
                       const uint8_t *ip, unsigned length, uint16_t port, int probe);
void zt_tick(ZtBridge *bridge, int64_t now);
int64_t zt_deadline(ZtBridge *bridge);
void zt_receive(ZtBridge *bridge, int64_t now, const uint8_t *address,
                int family, uint16_t port, uint32_t scope, const void *data, size_t length);
void zt_send_frame(ZtBridge *bridge, int64_t now, uint64_t network, uint64_t target, unsigned type,
                   const void *data, size_t length);
int zt_pop_frame(ZtBridge *bridge, uint64_t *network, uint64_t *source, unsigned *type, void *data, size_t capacity);
int zt_network_config(ZtBridge *bridge, uint64_t network, ZtIP *assigned, int *address_count,
                      uint64_t *mac, int *mtu, ZtRoute *routes);

#ifdef __cplusplus
}
#endif
