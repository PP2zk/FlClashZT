#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <cassert>
#include <fstream>
#include "../overlay/lan_paths.hpp"
#include "../overlay/hint_trace.hpp"

static void checkHintTrace() {
    using H = HintTrace;
    H h;
    h.note(42,0,123,H::Hello,true,H::Direct,1);
    assert(!h.count);
    h.watch(42,7,0);
    const uint8_t ip[16]={1,2,3,4};
    h.offer(42,1,ip,4,9993);
    assert(h.candidate(42,7,1,false)->port==9993);
    assert(!h.candidate(42,7,1,true) && !h.candidate(42,8,1,false));
    h.watch(42,7,15000);
    h.watch(42,7,30000);
    assert(h.candidate(42,7,30000,false));
    assert(!h.candidate(42,7,30001,false));
    h.offer(42,30100,ip,16,12345);
    assert(h.candidate(42,7,30101,true)->ip[3]==4);
    h.note(42,100,100,H::Solicitation,false,H::Relay,1,90);
    h.note(42,200,101,H::Solicitation,true,H::Relay,2,90);
    h.note(42,300,102,H::Solicitation,false,H::Relay,1,91);
    h.note(42,55000,103,H::Ack,false,H::Relay,0);
    h.note(42,63000,104,H::Frame,true,H::Direct,0);
    assert(h.count==5 && h.events[0].upstream==1 && h.events[1].upstream==1 &&
           h.events[2].upstream==2 && h.events[1].result==2 && h.events[3].trace==7 &&
           h.events[4].family==4 && h.events[4].packet==104);
    h.watch(42,0,63001);
    assert(!h.candidate(42,7,30101,true));
    h.note(42,63002,105,H::Frame,false,H::Relay,0);
    h.watch(43,8,0);
    h.watch(43,8,90100);
    h.offer(43,90101,ip,4,9993);
    assert(h.candidate(43,8,90102,false));
    h.note(43,90103,106,H::Echo,false,H::Direct,1);
    h.watch(43,8,110000);
    assert(!h.candidate(43,8,110001,false));
    assert(h.count==5);
    h.begin(1, 42);
    h.capture(99, 100);
    assert(h.read(1) == H::Tracked);
    h.capture(42, 101);
    h.queued(101);
    h.received(42, 1);
    assert(h.read(1) == (H::Tracked | H::Queued));
    h.route(101, H::Relay);
    h.sent(101, true);
    h.received(99, 0);
    assert(h.read(1) == (H::Tracked | H::Submitted | H::Relay));
    h.received(42, 1);
    h.received(42, 0);
    assert(h.read(1) == (H::Tracked | H::Submitted | H::Relay | H::RxRelay));
    h.begin(2, 42);
    h.capture(42, 102);
    h.route(102, H::Direct);
    h.sent(102, false);
    h.received(42, 0);
    assert(h.read(2) == (H::Tracked | H::Direct | H::Failed));
    h.begin(3, 43);
    h.capture(43, 103);
    h.queued(103);
    h.dropped(103);
    assert(h.read(3) == (H::Tracked | H::Dropped));
    h.begin(4, 43);
    h.capture(43, 104);
    h.route(104, H::Expired);
    h.sent(104, true);
    h.begin(132, 44);
    h.received(43, 1);
    assert(!h.read(4) && h.read(132) == H::Tracked);
    h.capture(44, 105);
    h.sent(105, true);
    h.received(44, 0);
    assert(h.read(132) == (H::Tracked | H::Submitted | H::RxDirect));
}


static sockaddr_storage address(int af, const char *text, unsigned port) {
    sockaddr_storage a{};
    a.ss_family = af;
    assert(inet_pton(af, text, writable_address(a)) == 1);
    if (af == AF_INET) reinterpret_cast<sockaddr_in &>(a).sin_port = htons(port);
    else reinterpret_cast<sockaddr_in6 &>(a).sin6_port = htons(port);
    return a;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    checkHintTrace();
    LanProbes probes;
    probes.begin(100);
    probes.pending = {42, 43};
    probes.received(42, 100); // old path, no new activity
    probes.received(43, 101);
    std::vector<uint64_t> sent;
    auto send = [&](uint64_t peer) { sent.push_back(peer); };
    for (int i = 0; i < 5; ++i) probes.retry(send);
    assert((sent == std::vector<uint64_t>{42, 42, 42}));
    assert(probes.pending.empty());
    probes.begin(200);
    probes.pending.insert(44);
    probes.retry(send);
    probes.received(44, 201);
    probes.retry(send);
    assert(sent.size() == 4 && sent.back() == 44);
    probes.pending.insert(45);
    probes.begin(300);
    probes.retry(send);
    assert(sent.size() == 4);
    const LocalPrefix v4{address(AF_INET, "10.4.7.10", 34001), 24};
    const LocalPrefix v6{address(AF_INET6, "fd01::2", 34002), 64};
    const std::string scope = "lan-v1 99 100 101";
    {
        ZtKnownPaths live;
        live.scope = scope;
        live.peers[42][0] = {v4, address(AF_INET, "10.4.7.20", 45678)};
        live.peers[42][1] = {v6, address(AF_INET6, "fd01::3", 23456)};
        std::ofstream file(argv[1], std::ios::binary);
        file << encode_paths(live);
        assert(file.good());
    }
    std::ifstream file(argv[1], std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(file)), {});
    ZtKnownPaths cold;
    cold.scope = "lan-v1 99 101";
    assert(!restore_paths(cold, data));
    cold.scope = "lan-v1 88 100 101";
    assert(!restore_paths(cold, data));
    cold.scope = scope;
    assert(!restore_paths(cold, data.substr(0, data.size() - 3)));
    for (const auto &bad : {"24 10.4.8.9 9993", "99 10.4.7.9 9993", "24 10.4.7.9 65536"})
        assert(!restore_paths(cold, scope + "\n42 10.4.7.10 " + bad + "\nend 1\n"));
    assert(cold.peers.empty());
    assert(restore_paths(cold, data));
    assert(encode_paths(cold) == cold.saved);
    sockaddr_storage result{};
    LocalPrefix changed{address(AF_INET, "10.4.7.10", 45230), 24};
    assert(match_path(cold, {changed, v6}, 42, AF_INET, &result));
    assert(ntohs(reinterpret_cast<sockaddr_in &>(result).sin_port) == 45678);
    assert(match_path(cold, {changed, v6}, 42, AF_INET6, &result));
    assert(ntohs(reinterpret_cast<sockaddr_in6 &>(result).sin6_port) == 23456);
    assert(!match_path(cold, {changed}, 42, AF_INET6, &result));
    assert(!match_path(cold, {changed}, 43, -1, &result));
    assert(!match_path(cold, {}, 42, -1, &result));
    changed.bits = 23;
    assert(!match_path(cold, {changed}, 42, -1, &result));
    changed = {address(AF_INET, "10.4.7.11", 45230), 24};
    assert(!match_path(cold, {changed}, 42, -1, &result));
}
