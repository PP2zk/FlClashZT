//go:build android && cgo

package ztbridge

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
	"golang.org/x/sys/unix"
)

type Split struct {
	tun           atomic.Pointer[tunEndpoint]
	routing       atomic.Pointer[routingTable]
	proxy         *os.File
	stop          chan struct{}
	once          sync.Once
	workers       sync.WaitGroup
	drops         atomic.Uint64
	underlay      atomic.Pointer[underlay]
	changed       chan struct{}
	routesChanged atomic.Pointer[func()]
}

type tunEndpoint struct {
	writeMu  sync.Mutex // serialize write deadlines per descriptor
	base     []netip.Prefix
	file     *os.File
	routes   []netip.Prefix
	replaced chan struct{}
}

func (tun *tunEndpoint) close() {
	close(tun.replaced)
	_ = tun.file.Close()
}

// Attach owns the Android descriptor even when setup fails. The returned
// descriptor belongs to the caller until the proxy listener accepts it.
func Attach(fd int, ipv4, ipv6 netip.Addr, home string, protect func(int) bool, networks []networkConfig, tunRoutes, baseRoutes []netip.Prefix) (*Split, int, error) {
	tun := os.NewFile(uintptr(fd), "android-vpn")
	var n *node
	var paths knownPaths
	if len(networks) > 0 {
		sockets, err := openNodeSockets(protect, loadPorts(home))
		if err != nil {
			_ = tun.Close()
			return nil, 0, err
		}
		paths = newKnownPaths()
		n, err = sockets.start(home, paths, networks)
		if err != nil {
			paths.close()
			_ = tun.Close()
			return nil, 0, err
		}
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = tun.Close()
		if n != nil {
			n.closeCore()
			n.closeSockets()
			paths.close()
		}
		return nil, 0, err
	}
	s := &Split{changed: make(chan struct{}, 1), proxy: os.NewFile(uintptr(pair[0]), "mihomo-packets"), stop: make(chan struct{})}
	table := newRoutingTable(networks)
	s.routing.Store(table)
	s.tun.Store(&tunEndpoint{file: tun, base: baseRoutes, routes: tunRoutes, replaced: make(chan struct{})})
	toZT := make(chan []byte, 128)
	overlayReplies := make(chan []byte, 128)
	s.workers.Add(2)
	go s.route(toZT)
	go s.readProxy()
	if n != nil {
		s.workers.Add(2)
		go s.writeOverlay(overlayReplies)
		go s.runNode(n, paths, home, protect, tunAddresses{ipv4, ipv6}, networks, toZT, overlayReplies)
	}
	return s, pair[1], nil
}

func (s *Split) Close() {
	s.once.Do(func() {
		close(s.stop)
		if tun := s.tun.Swap(nil); tun != nil {
			tun.close()
		}
		_ = s.proxy.Close()
		s.workers.Wait()
	})
}

// WatchRoutes installs a nonblocking signal for the Android TUN owner.
// It reads the current snapshot separately, including once on registration.
func (s *Split) WatchRoutes(notify func()) {
	s.routesChanged.Store(&notify)
	notify()
}

func (s *Split) notifyRoutes() {
	if fn := s.routesChanged.Load(); fn != nil {
		(*fn)()
	}
}

// ManagedRoutes returns the controller-managed prefixes for the next TUN.
func (s *Split) ManagedRoutes() string {
	return s.routing.Load().json
}

// ReplaceTun takes ownership of the descriptor and the route snapshot used
// by Android to establish it. The existing overlay and proxy stay running.
func (s *Split) ReplaceTun(fd int, routes string) {
	file := os.NewFile(uintptr(fd), "android-vpn")
	if file == nil {
		return
	}
	var snapshot struct{ Routes, Base []netip.Prefix }
	if err := json.Unmarshal([]byte(routes), &snapshot); err != nil {
		log.Errorln("ZeroTier could not apply an invalid Android TUN route snapshot: %v", err)
		_ = file.Close()
		return
	}
	next := &tunEndpoint{file: file, routes: snapshot.Routes, base: snapshot.Base, replaced: make(chan struct{})}
	for {
		current := s.tun.Load()
		if current == nil {
			next.close()
			return
		}
		if s.tun.CompareAndSwap(current, next) {
			current.close()
			return
		}
	}
}

func (s *Split) SetUnderlay(handle uint64, addresses, device string, internetV6 bool) {
	network := &underlay{handle: handle, device: device, internetV6: internetV6}
	for _, text := range strings.Split(addresses, ",") {
		prefix, err := netip.ParsePrefix(text)
		if err == nil && !prefix.Addr().Is4In6() && prefix.Addr().IsGlobalUnicast() {
			network.addresses = append(network.addresses, prefix)
		}
	}
	s.underlay.Store(network)
	select {
	case s.changed <- struct{}{}:
	default: // the reader takes the latest complete snapshot
	}
}

func (s *Split) dropped(reason string) {
	if n := s.drops.Add(1); n == 1 || n%256 == 0 {
		log.Warnln("VPN bridge: %s (total=%d)", reason, n)
	}
}

func (s *Split) offer(queue chan<- []byte, packet []byte) {
	select {
	case queue <- packet:
	default:
		s.dropped("overlay queue full")
	}
}

func (s *Split) route(toZT chan<- []byte) {
	defer s.workers.Done()
	buf := make([]byte, 65535)
	for {
		tun := s.tun.Load()
		if tun == nil {
			return
		}
		length, err := tun.file.Read(buf)
		if err != nil {
			// Android can invalidate the old descriptor before JNI receives
			// its replacement. Keep the reader available for the new TUN.
			select {
			case <-s.stop:
				return
			case <-tun.replaced:
				continue
			}
		}
		raw := buf[:length]
		networks := s.routing.Load().networks
		if len(networks) == 0 && len(tun.routes) == 0 {
			s.forwardProxy(raw)
			continue
		}
		packet, _, dst := ipAddresses(raw)
		if network, claimed := lookupNetwork(networks, dst); claimed {
			if network != 0 {
				s.offer(toZT, slices.Clone(packet))
			}
			continue
		}
		// A route withdrawn by the controller can still be present on the
		// old Android interface. Do not send its pending packets to Mihomo.
		if !isTunAddress(dst) {
			// A narrower base route may still cover part of a withdrawn prefix.
			contains := func(prefix netip.Prefix) bool { return prefix.Contains(dst) }
			if slices.ContainsFunc(tun.routes, contains) && !slices.ContainsFunc(tun.base, contains) {
				continue
			}
		}
		s.forwardProxy(raw)
	}
}

func (s *Split) forwardProxy(raw []byte) {
	_ = s.proxy.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := s.proxy.Write(raw); err != nil || n != len(raw) {
		s.dropped("proxy write failed")
	}
}

func (s *Split) readProxy() {
	defer s.workers.Done()
	buf := make([]byte, 65535)
	for {
		length, err := s.proxy.Read(buf)
		if err != nil {
			return
		}
		// Consume before the next read. Socket backpressure stays on the
		// public side and cannot exhaust the overlay queue.
		s.writeTun(buf[:length])
	}
}

func (s *Split) writeOverlay(overlay <-chan []byte) {
	defer s.workers.Done()
	for {
		select {
		case <-s.stop:
			return
		case packet := <-overlay:
			s.writeTun(packet)
		}
	}
}

func (s *Split) writeTun(packet []byte) {
	for {
		tun := s.tun.Load()
		if tun == nil {
			return
		}
		tun.writeMu.Lock()
		if s.tun.Load() != tun {
			tun.writeMu.Unlock()
			continue
		}
		_ = tun.file.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := tun.file.Write(packet)
		tun.writeMu.Unlock()
		if err != nil || n != len(packet) {
			s.dropped("TUN write failed")
		}
		return
	}
}

// Each node gets its own receive queue. The SDK is retired before the
// sockets are closed, then the old queue's readers are joined.
func listenNode(n *node) (<-chan datagram, <-chan error, func()) {
	wire := make(chan datagram, 128)
	failed := make(chan error, 1)
	var readers sync.WaitGroup
	for _, socket := range n.sockets {
		socket := socket // The pinned module uses Go 1.21 loop variable semantics.
		readers.Go(func() { readSocket(socket, wire, failed) })
	}
	return wire, failed, func() {
		n.closeCore()
		n.closeSockets()
		readers.Wait()
	}
}

func (s *Split) runNode(n *node, paths knownPaths, home string, protect func(int) bool, tun tunAddresses, networks []networkConfig, packets <-chan []byte, toTun chan<- []byte) {
	defer s.workers.Done()
	defer paths.close()
	feed := startStatusFeed(home)
	defer feed.close()
	nodeID := n.idString()
	history := make(addressHistory)
	n.history = history
	public := openPublic(home, nodeID, time.Now(), networks)
	defer func() { public.save(time.Now()) }()
	n.public = public
	generation := uint32(1)
	n.generation = generation
	var events eventHistory
	journal := openPathJournal(home)
	defer journal.close()
	n.watch.journal = journal
	record := func(event string) { events.record(event); journal.add(event, 0, 0) }
	record("node_started")
	timer := time.NewTimer(0)
	defer timer.Stop()
	wire, failed, closeNode := listenNode(n)
	defer func() {
		if closeNode != nil {
			closeNode()
		}
	}()
	var activeUnderlay uint64
	var selected uint64
	var applied *underlay
	var hasObservedNetwork bool
	var retry recoveryBackoff
	var cooldown time.Time
	var pending *underlay
	var forced bool
	retire := func() {
		if closeNode != nil {
			closeNode()
		}
		n, wire, failed, closeNode, applied = nil, nil, nil, nil, nil
	}
	var retryAt, nextSnapshot time.Time
	ports := n.ports
	effective := networks
	refreshRoutes := func() {
		if n.configure() {
			record("network_config_changed")
			if next := applyManagedRoutes(effective, networks, n.managedRoutes); next != nil {
				effective = next
				table := newRoutingTable(effective)
				if s.routing.Swap(table).json != table.json {
					s.notifyRoutes()
				}
			}
		}
	}
	n.tick(time.Now())
	refreshRoutes()
	var rearm bool
	for {
		if rearm {
			rearm = false
			var due, recheck time.Time
			var deadline int64
			waiting := false
			if n == nil || forced || selected != activeUnderlay || (applied != nil && pending != nil && lostAddresses(applied.addresses, pending.addresses)) {
				due = retryAt
				if retry.until.After(due) {
					due = retry.until
				}
			}
			if n != nil {
				deadline = n.deadline()
				if applied != nil {
					recheck = n.recheck.due
					if due.IsZero() && activeUnderlay != 0 {
						for _, link := range n.networks {
							if link.ready && len(link.waiting) > 0 {
								waiting = true
								break
							}
						}
					}
				}
			}
			delay := nextNodeWake(time.Now(), deadline, n != nil, due, nextSnapshot, recheck, waiting)
			if n != nil && len(n.watch.pending) > 0 {
				delay = min(delay, time.Second)
			}
			timer.Reset(delay)
		}
		select {
		case <-s.stop:
			return
		case <-feed.request:
			feed.reply <- n.status(nodeID, effective, events)
			continue
		case pkt := <-packets:
			if n != nil {
				idle := len(n.watch.pending) == 0
				n.push(time.Now(), pkt, tun, effective)
				if idle && len(n.watch.pending) > 0 {
					rearm = true
				}
			}
		case err := <-failed:
			record("reader_failed")
			log.Warnln("ZeroTier UDP reader stopped: %v", err)
			retire()
			retry.failed(time.Now())
			rearm = true
		case pkt := <-wire:
			n.wire(time.Now(), pkt)
		case <-s.changed:
			timer.Reset(0)
			continue
		case <-timer.C:
			rearm = true
			now := time.Now()
			network := s.underlay.Load()
			var target uint64
			if network != nil {
				target = network.handle
			}
			if !hasObservedNetwork && target != 0 {
				hasObservedNetwork = true
				if n != nil {
					if err := bindNetwork(n.sockets, target); err != nil {
						record("binding_failed")
						log.Warnln("ZeroTier initial network binding failed: %v", err)
						retire()
						retry.failed(now)
					} else {
						activeUnderlay = target
					}
				}
			}
			if network != pending {
				pending = network
				if target != selected {
					if target != 0 && selected != 0 {
						retry = recoveryBackoff{}
					}
					selected = target
					retryAt = now.Add(300 * time.Millisecond)
					if target == 0 {
						retryAt = now.Add(2 * time.Second)
					}
				} else if applied != nil && lostAddresses(applied.addresses, network.addresses) {
					retryAt = now.Add(300 * time.Millisecond)
				}
			}
			changed := target != activeUnderlay || (applied != nil && network != nil && lostAddresses(applied.addresses, network.addresses))
			if n != nil && !changed && target != 0 && n.stalled(now) && !now.Before(cooldown) {
				record("demand_stalled")
				log.Warnln("ZeroTier demand persisted without peer replies after probing")
				cooldown = now.Add(2 * time.Minute)
				forced = true
			}
			if (changed || forced || n == nil) && !now.Before(retryAt) && !now.Before(retry.until) {
				if changed && n != nil {
					record("underlay_changed")
				}
				retire()
				sockets, err := openNodeSockets(protect, ports)
				if err != nil {
					record("socket_open_failed")
					log.Warnln("ZeroTier could not reopen its Android UDP sockets: %v", err)
					retry.failed(time.Now())
					continue
				}
				if target != 0 {
					if err := bindNetwork(sockets.connections, target); err != nil {
						record("binding_failed")
						log.Warnln("ZeroTier network binding failed: %v", err)
						for _, socket := range sockets.connections {
							_ = socket.Close()
						}
						retry.failed(time.Now())
						continue
					}
				}
				next, err := sockets.start(home, paths, networks)
				if err != nil {
					record("node_start_failed")
					log.Warnln("ZeroTier could not switch Android networks: %v", err)
					retry.failed(time.Now())
					continue
				}
				forced = false
				ports = next.ports
				n, activeUnderlay = next, target
				if nextID := n.idString(); nextID != nodeID {
					clear(history)
					nodeID = nextID
					public = openPublic(home, nodeID, time.Now(), networks)
				}
				n.history = history
				n.public = public
				n.watch.journal = journal
				record("node_reopened")
				applied = nil
				generation++
				n.generation = generation
				nextSnapshot = time.Time{}
				wire, failed, closeNode = listenNode(n)
				log.Infoln("ZeroTier reopened its UDP sockets")
				now = time.Now()
			}
			if n != nil && network != nil && target == activeUnderlay && network != applied && (!changed || applied == nil) {
				n.linkChanged(applied, network)
				n.setLocalAddresses(network.addresses)
				applied = network
				nextSnapshot = now.Add(5 * time.Second)
			}
			if n != nil && applied != nil {
				n.recheckPaths(now)
				if !changed && target != 0 {
					n.retryNeighbors(now)
				}
			}
			if n != nil && applied != nil && !now.Before(nextSnapshot) {
				n.refreshPaths()
				public.save(now)
				nextSnapshot = now.Add(5 * time.Second)
			}
			if n != nil && now.UnixMilli() >= n.deadline() {
				n.tick(now)
			}
		}
		if n == nil {
			continue
		}
		if n.faulted() {
			log.Errorln("ZeroTier stopped after a state storage error")
			return
		}
		refreshRoutes()
		n.drain(time.Now(), tun, effective, func(packet []byte) { s.offer(toTun, slices.Clone(packet)) })
	}
}
