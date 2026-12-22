package fakeip

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/component/profile/cachefile"
)

// One bounded address space per family. The ordinary /16 fits in full.
// A DNS answer may be cached longer than its advertised TTL. Do not reuse
// a recently issued or accessed address, even when a small prefix fills.
const maxBindings = 1 << 16
const minimumHold = 5 * time.Minute

var ErrBusy = errors.New("fake-IP pool has no reusable address")
var ErrStorage = errors.New("fake-IP state unavailable")
var allocations, evictions, openings, restores, exhausted, storageErrors, flushes atomic.Uint64

type PoolStats struct {
	Opens, Restored, Allocations, Evictions, Exhausted, StorageErrors, Flushes uint64
}

func Stats() PoolStats {
	return PoolStats{openings.Load(), restores.Load(), allocations.Load(), evictions.Load(), exhausted.Load(), storageErrors.Load(), flushes.Load()}
}

type binding struct {
	ip    netip.Addr
	host  string
	until int64
}
type leaseBook struct {
	sync.Mutex
	db     *bbolt.DB
	bucket string
	cursor netip.Addr
	full   netip.Prefix
	recent list.List
	byIP   map[netip.Addr]*list.Element
	byHost map[string][]*list.Element
	now    func() time.Time
}
type managedPool struct {
	persistent bool
	hold       time.Duration
}

// A reload can overlap requests on the previous resolver. Both must see
// the same cursor and lease renewals. Keep explicit memory-only policy separate.
var books struct {
	sync.Mutex
	slots [2][2]*leaseBook
}

func (p *Pool) book() (*leaseBook, error) {
	family, mode := 0, 0
	var db *bbolt.DB
	if p.first.Is6() {
		family = 1
	}
	if p.managed.persistent {
		mode = 1
		db = cachefile.Cache().DB
		if db == nil {
			storageErrors.Add(1)
			return nil, ErrStorage
		}
	}
	books.Lock()
	defer books.Unlock()
	b := books.slots[family][mode]
	if b != nil && b.db == db {
		return b, nil
	}
	b, err := openBook(db, p.first.Is6(), p.usable, p.managed.hold)
	if err != nil {
		storageErrors.Add(1)
		return nil, ErrStorage
	}
	books.slots[family][mode] = b
	return b, nil
}

func openBook(db *bbolt.DB, v6 bool, inRange func(netip.Addr) bool, hold time.Duration) (*leaseBook, error) {
	legacy := "fakeip"
	if v6 {
		legacy = "fakeip6"
	}
	b := &leaseBook{db: db, bucket: "flclashzt-v1-" + legacy, now: time.Now}
	b.reset()
	if db != nil {
		var rows []binding
		err := db.Update(func(tx *bbolt.Tx) error {
			bucket := tx.Bucket([]byte(b.bucket))
			if bucket == nil {
				var err error
				bucket, err = tx.CreateBucket([]byte(b.bucket))
				if err != nil {
					return err
				}
				// Only migrate mutually consistent pairs. Never trust the old
				// shutdown-only cursor or mutate the upstream rollback bucket.
				if old := tx.Bucket([]byte(legacy)); old != nil {
					until := b.now().Add(2 * hold).UnixMilli()
					if err = old.ForEach(func(k, v []byte) error {
						ip, ok := netip.AddrFromSlice(k)
						if !ok || ip.Is6() != v6 || !inRange(ip) || !validName(string(v)) || !bytes.Equal(old.Get(v), k) {
							return nil
						}
						return putBinding(bucket, binding{ip, string(v), until})
					}); err != nil {
						return err
					}
				}
			}
			b.cursor, _ = netip.AddrFromSlice(bucket.Get([]byte("cursor")))
			return bucket.ForEach(func(k, v []byte) error {
				if string(k) == "cursor" {
					return nil
				}
				ip, ok := netip.AddrFromSlice(k)
				if !ok || ip.Is6() != v6 || len(v) < 9 || !validName(string(v[8:])) {
					return ErrStorage
				}
				rows = append(rows, binding{ip, string(v[8:]), int64(binary.BigEndian.Uint64(v))})
				return nil
			})
		})
		if err != nil {
			return nil, err
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].until < rows[j].until })
		for _, row := range rows {
			b.add(row)
		}
		restores.Add(uint64(len(rows)))
	}
	openings.Add(1)
	return b, nil
}
func validName(host string) bool {
	if host == "" || len(host) > 255 || !utf8.ValidString(host) || strings.ContainsRune(host, 0) {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}
func (b *leaseBook) reset() {
	b.byIP = make(map[netip.Addr]*list.Element)
	b.byHost = make(map[string][]*list.Element)
	b.recent.Init()
	b.cursor = netip.Addr{}
	b.full = netip.Prefix{}
}
func (b *leaseBook) add(row binding) {
	e := b.recent.PushBack(&row)
	b.byIP[row.ip] = e
	b.byHost[row.host] = append(b.byHost[row.host], e)
}
func (b *leaseBook) drop(e *list.Element) {
	row := e.Value.(*binding)
	delete(b.byIP, row.ip)
	entries := b.byHost[row.host]
	for i, entry := range entries {
		if entry != e {
			continue
		}
		copy(entries[i:], entries[i+1:])
		entries[len(entries)-1] = nil
		entries = entries[:len(entries)-1]
		if len(entries) == 0 {
			delete(b.byHost, row.host)
		} else {
			b.byHost[row.host] = entries
		}
		break
	}
	b.recent.Remove(e)
}

// Store one authoritative reverse row. Rebuild the forward index on open.
// The assignment, any eviction and the next allocation position commit together.
func putBinding(bucket *bbolt.Bucket, row binding) error {
	data := binary.BigEndian.AppendUint64(nil, uint64(row.until))
	return bucket.Put(row.ip.AsSlice(), append(data, row.host...))
}
func (b *leaseBook) commit(row binding, old *list.Element, allocate bool) error {
	if b.db == nil {
		return nil
	}
	err := b.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte(b.bucket))
		if bucket == nil {
			return ErrStorage
		}
		if old != nil {
			if err := bucket.Delete(old.Value.(*binding).ip.AsSlice()); err != nil {
				return err
			}
		}
		if allocate {
			if err := bucket.Put([]byte("cursor"), row.ip.AsSlice()); err != nil {
				return err
			}
		}
		return putBinding(bucket, row)
	})
	if err != nil {
		storageErrors.Add(1)
		return ErrStorage
	}
	return nil
}

func (p *Pool) usable(ip netip.Addr) bool {
	return ip.IsValid() && !ip.Less(p.first) && ip.Less(p.last)
}

// Randomize only a cold start with no saved cursor. This reduces collisions
// with addresses that clients retained from an older memory-only process.
func (p *Pool) startAddress() netip.Addr {
	raw := p.ipnet.Masked().Addr().AsSlice()
	seed := make([]byte, len(raw))
	rand.Read(seed)
	for i := p.ipnet.Bits(); i < len(raw)*8; i++ {
		raw[i/8] |= seed[i/8] & (128 >> uint(i%8))
	}
	ip, _ := netip.AddrFromSlice(raw)
	if !p.usable(ip) {
		return p.first
	}
	return ip
}
func (p *Pool) next(b *leaseBook, now int64) (netip.Addr, *list.Element) {
	ip := b.cursor.Next()
	if !p.usable(b.cursor) {
		ip = p.startAddress()
	} else if ip == p.last {
		ip = p.first
	}
	// Once the range is full, replacement in place preserves occupancy.
	// Avoid rescanning every address on each subsequent cache miss.
	if b.full == p.ipnet.Masked() {
		ip = netip.Addr{}
	}
	start := ip
	for ip.IsValid() && b.byIP[ip] != nil {
		ip = ip.Next()
		if ip == p.last {
			ip = p.first
		}
		if ip == start {
			b.full = p.ipnet.Masked()
			ip = netip.Addr{}
			break
		}
	}
	if ip.IsValid() && len(b.byIP) < maxBindings {
		return ip, nil
	}
	for e := b.recent.Front(); e != nil; e = e.Next() {
		row := e.Value.(*binding)
		if row.until > now {
			continue
		}
		if ip.IsValid() {
			return ip, e
		}
		if p.usable(row.ip) {
			return row.ip, e
		}
	}
	return netip.Addr{}, nil
}
func (p *Pool) renew(b *leaseBook, e *list.Element) error {
	row := e.Value.(*binding)
	b.recent.MoveToBack(e)
	now := b.now()
	// Amortize commits while always keeping at least one full hold interval.
	if row.until >= now.Add(p.managed.hold).UnixMilli() {
		return nil
	}
	updated := *row
	updated.until = now.Add(2 * p.managed.hold).UnixMilli()
	if err := b.commit(updated, nil, false); err != nil {
		return err
	}
	*row = updated
	return nil
}

func (p *Pool) LookupChecked(host string) (netip.Addr, error) {
	if p.managed == nil {
		return p.Lookup(host), nil
	}
	host = strings.ToLower(host)
	if !validName(host) {
		return netip.Addr{}, errors.New("invalid fake-IP name")
	}
	b, err := p.book()
	if err != nil {
		return netip.Addr{}, err
	}
	b.Lock()
	defer b.Unlock()
	// Keep old ranges reversible while another profile is selected.
	for _, e := range b.byHost[host] {
		if !p.usable(e.Value.(*binding).ip) {
			continue
		}
		if err := p.renew(b, e); err != nil {
			return netip.Addr{}, err
		}
		return e.Value.(*binding).ip, nil
	}
	now := b.now()
	ip, victim := p.next(b, now.UnixMilli())
	if !ip.IsValid() {
		exhausted.Add(1)
		return ip, ErrBusy
	}
	row := binding{ip, host, now.Add(2 * p.managed.hold).UnixMilli()}
	if err := b.commit(row, victim, true); err != nil {
		return netip.Addr{}, err
	}
	if victim != nil {
		if victim.Value.(*binding).ip != ip {
			b.full = netip.Prefix{}
		}
		b.drop(victim)
		evictions.Add(1)
	}
	b.add(row)
	b.cursor = ip
	allocations.Add(1)
	return ip, nil
}
func (p *Pool) reverse(ip netip.Addr, touch bool) (string, bool) {
	if !p.usable(ip) {
		return "", false
	}
	b, err := p.book()
	if err != nil {
		return "", false
	}
	b.Lock()
	defer b.Unlock()
	e := b.byIP[ip]
	if e == nil {
		return "", false
	}
	if touch && p.renew(b, e) != nil {
		return "", false
	}
	return e.Value.(*binding).host, true
}
func (p *Pool) flushBook() error {
	b, err := p.book()
	if err != nil {
		return err
	}
	b.Lock()
	defer b.Unlock()
	if b.db != nil {
		err = b.db.Update(func(tx *bbolt.Tx) error {
			if err := tx.DeleteBucket([]byte(b.bucket)); err != nil {
				return err
			}
			_, err := tx.CreateBucket([]byte(b.bucket))
			return err
		})
		if err != nil {
			return err
		}
	}
	b.reset()
	flushes.Add(1)
	return nil
}
