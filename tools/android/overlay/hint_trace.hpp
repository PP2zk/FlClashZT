#pragma once
#include <chrono>
#include <cstring>
#include <cstdint>
#include <map>

// Owned by one Switch on the serialized Android node loop. Never export
// addresses or packet IDs. A receipt is peer activity, not an ARP/NS ACK.
class HintTrace {
public:
    enum : unsigned {
        Identity = 1, Upstream = 2, Queued = 4, Submitted = 8, Failed = 16,
        Dropped = 32, Direct = 64, Relay = 128, Expired = 256,
        RxDirect = 512, RxRelay = 1024, Tracked = 2048, Waiting = 4096
    };
    // Serialized node loop. Only the current recovery window can produce
    // records. Never retain packet bytes, addresses or peer IDs in the journal.
    struct Event {
        uint64_t packet;
        int64_t at;
        unsigned trace, kind, family, route, upstream, result;
    };
    enum Kind : unsigned { Frame=1, Multicast, Control, Hello, Echo, Push, Rendezvous, Ack, HandshakeAck, Solicitation };
    static constexpr unsigned limit = 32;
    Event events[limit]{};
    unsigned count = 0;
    // Private per-window recommendations, independent of journal sampling.
    // Only the SDK's authenticated upstream handler can supply these.
    struct Candidate {
        uint8_t ip[16]{};
        uint16_t port=0;
        int64_t at=0;
    };
    struct Window {
        unsigned trace, left;
        int64_t until;
        unsigned seen=0;
        Candidate offered[2]{};
        int64_t demandUntil=0;
    };
    bool helloSubmitted=false;
    void offer(uint64_t peer, int64_t now, const void *ip, unsigned len, uint16_t port) {
        auto it=windows.find(peer);
        if (it==windows.end() || !port || (len!=4 && len!=16) || now>=it->second.demandUntil) return;
        auto &dst=it->second.offered[len==16];
        std::memcpy(dst.ip,ip,len);
        dst.port=port;
        dst.at=now;
    }
    const Candidate *candidate(uint64_t peer, unsigned trace, int64_t now, bool v6) const {
        auto it=windows.find(peer);
        if (it==windows.end() || it->second.trace!=trace || now>=it->second.demandUntil) return nullptr;
        const auto &v=it->second.offered[v6];
        return v.port && now>=v.at && now-v.at<30000 ? &v : nullptr;
    }
    std::map<uint64_t, Window> windows;
    std::map<uint64_t, unsigned> relays;

    void watch(uint64_t peer, unsigned trace, int64_t now) {
        if (!trace) { windows.erase(peer); return; }
        auto it = windows.find(peer);
        // Sampling ends after 90 s. Recovery follows active demand independently.
        if (it != windows.end() && it->second.trace == trace) {
            auto &w=it->second;
            if (now>=w.demandUntil) w.offered[0]=w.offered[1]=Candidate{};
            w.demandUntil=now+18000;
            return;
        }
        if (windows.size() >= 128) {
            for (auto i=windows.begin(); i!=windows.end();)
                if (i->second.demandUntil <= now) i=windows.erase(i); else ++i;
            if (windows.size() >= 128) return;
        }
        windows[peer] = {trace, 24, now + 90000};
        windows[peer].demandUntil=now+18000;
    }
    void note(uint64_t peer, int64_t now, uint64_t packet, unsigned kind,
              bool v4, unsigned route, unsigned result, uint64_t relay=0) {
        if (windows.empty() || count >= limit) return;
        auto it = windows.find(peer);
        if (it == windows.end()) return;
        auto &w=it->second;
        if (now >= w.until || !w.left) return;
        // Keep space for late replies and handshake events on long outages.
        unsigned bit=1u << (kind + (result ? 12 : 0));
        if ((w.seen & bit) && (kind <= Control || (w.left <= 8 && kind != Solicitation))) return;
        w.seen |= bit;
        --w.left;
        unsigned slot=0;
        if (relay && route == Relay) {
            if (!relays.count(relay) && relays.size()<32) {
                const unsigned next=unsigned(relays.size())+1;
                relays.emplace(relay,next);
            }
            auto r=relays.find(relay);
            if (r!=relays.end()) slot=r->second;
        }
        // A proactive HELLO may run before the next SDK clock update.
        const auto stamp = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        events[count++]={packet,stamp,w.trace,kind,v4?4u:6u,route,slot,result};
    }

    uint64_t armed = 0;

    void begin(uint64_t token, uint64_t peer) {
        auto &s = slots[token % capacity];
        if (s.token) {
            if (s.flags & (Queued | Waiting)) pending.erase(s.packet);
            forget(s);
        }
        s = {token, peer, 0, Tracked};
        armed = token;
    }
    void capture(uint64_t peer, uint64_t packet) {
        if (!armed) return;
        auto &s = slots[armed % capacity];
        if (s.peer != peer) return;
        s.packet = packet;
        s.flags |= Waiting;
        pending[packet] = armed;
        armed = 0;
    }
    bool tracking(uint64_t packet) { return find(packet) != nullptr; }
    void queued(uint64_t packet) {
        if (auto *s = find(packet)) s->flags = Tracked | Queued;
    }
    void dropped(uint64_t packet) {
        if (auto *s = find(packet)) {
            s->flags = Tracked | Dropped;
            pending.erase(packet);
        }
    }
    void route(uint64_t packet, unsigned route) {
        if (auto *s = find(packet)) s->flags |= route;
    }
    void sent(uint64_t packet, bool ok) {
        if (auto *s = find(packet)) {
            s->flags &= ~(Queued | Waiting);
            s->flags |= ok ? Submitted : Failed;
            pending.erase(packet);
            if (ok) listening.emplace(s->peer, s->token);
        }
    }
    void received(uint64_t peer, unsigned hops) {
        if (listening.empty()) return;
        auto range = listening.equal_range(peer);
        for (auto i = range.first; i != range.second; ++i)
            slots[i->second % capacity].flags |= hops ? RxRelay : RxDirect;
        listening.erase(range.first, range.second);
    }
    unsigned read(uint64_t token) const {
        const auto &s = slots[token % capacity];
        return token && s.token == token ? s.flags : 0;
    }

private:
    struct Slot { uint64_t token, peer, packet; unsigned flags; };
    static constexpr unsigned capacity = 128;
    Slot slots[capacity]{};
    std::map<uint64_t, uint64_t> pending;
    std::multimap<uint64_t, uint64_t> listening;
    Slot *find(uint64_t packet) {
        if (pending.empty()) return nullptr;
        auto it = pending.find(packet);
        return it == pending.end() ? nullptr : &slots[it->second % capacity];
    }
    void forget(const Slot &s) {
        auto range = listening.equal_range(s.peer);
        for (auto i = range.first; i != range.second; ++i) {
            if (i->second == s.token) { listening.erase(i); break; }
        }
    }
};
