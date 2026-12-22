package fakeip

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestAndroidBoundedReuse(t *testing.T) {
	for _, prefix := range []string{"198.18.0.0/29", "fd00::/125"} {
		p, err := New(Options{IPNet: netip.MustParsePrefix(prefix), Managed: true, AnswerTTL: 600})
		if err != nil {
			t.Fatal(err)
		}
		b, err := p.book()
		if err != nil {
			t.Fatal(err)
		}
		b.reset()
		now := time.Now()
		b.now = func() time.Time { return now }
		a := p.Lookup("a.test")
		old := p.Lookup("b.test")
		c := p.Lookup("c.test")
		if !a.IsValid() || a == old || a == c || old == c || !p.usable(c) {
			t.Fatal("bad pool")
		}
		now = now.Add(11 * time.Minute)
		if h, ok := p.LookBack(a); !ok || h != "a.test" {
			t.Fatal("missing active mapping")
		}
		if _, err := p.LookupChecked("d.test"); !errors.Is(err, ErrBusy) {
			t.Fatal("guarded lease overwritten")
		}
		now = now.Add(10 * time.Minute)
		before := Stats().Evictions
		if ip := p.Lookup("d.test"); ip != old || !p.Exist(a) || !p.Exist(c) || Stats().Evictions != before+1 {
			t.Fatal("did not evict coldest address")
		}
		if h, ok := p.LookBack(old); !ok || h != "d.test" {
			t.Fatal("bad reverse")
		}
		b.now = time.Now
		if err := p.FlushFakeIP(); err != nil || p.Exist(a) {
			t.Fatal("flush", err)
		}
	}
}
func TestAndroidConcurrentPoolReload(t *testing.T) {
	opts := Options{IPNet: netip.MustParsePrefix("198.18.0.0/16"), Managed: true}
	p, _ := New(opts)
	q, _ := New(opts)
	first := p.Lookup("one.test")
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.CloneFrom(p)
			if ip := q.Lookup("ONE.test"); ip != first {
				t.Error("lost allocation")
			}
			if h, ok := p.LookBack(first); !ok || h != "one.test" {
				t.Error("lost reverse")
			}
		}()
	}
	wg.Wait()
}

func TestAndroidRangeChange(t *testing.T) {
	p, _ := New(Options{IPNet: netip.MustParsePrefix("198.18.0.0/16"), Managed: true})
	q, _ := New(Options{IPNet: netip.MustParsePrefix("198.19.0.0/16"), Managed: true})
	a := p.Lookup("same.test")
	b := q.Lookup("same.test")
	if !p.usable(a) || !q.usable(b) || q.Exist(a) || p.Exist(b) || p.Lookup("same.test") != a || q.Lookup("same.test") != b {
		t.Fatal("cross-range alias")
	}
}
