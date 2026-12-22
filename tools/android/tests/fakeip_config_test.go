package config

import (
	"context"
	"errors"
	"fmt"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
	D "github.com/metacubex/mihomo/dns"
	wire "github.com/miekg/dns"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func testDNS(t *testing.T, profile string) (*DNS, *D.Service, *D.ResolverEnhancer) {
	t.Helper()
	raw, err := UnmarshalRawConfig([]byte("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [1.1.1.1]\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-range6: fd00::/64\n" + profile))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseDNS(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	mapper := D.NewEnhancer(D.EnhancerConfig{EnhancedMode: cfg.EnhancedMode, IPv6: true, FakeIPPool: cfg.FakeIPPool, FakeIPPool6: cfg.FakeIPPool6, FakeIPTTL: cfg.FakeIPTTL, FakeIPSkipper: cfg.FakeIPSkipper})
	return cfg, D.NewService(nil, mapper), mapper
}
func testQuery(t *testing.T, s *D.Service, name string, kind uint16) netip.Addr {
	t.Helper()
	a, err := s.ServeMsg(context.Background(), new(wire.Msg).SetQuestion(name+".", kind))
	if err != nil || len(a.Answer) != 1 {
		t.Fatalf("no fake answer: %v", err)
	}
	switch rr := a.Answer[0].(type) {
	case *wire.A:
		ip, _ := netip.AddrFromSlice(rr.A)
		return ip.Unmap()
	case *wire.AAAA:
		ip, _ := netip.AddrFromSlice(rr.AAAA)
		return ip
	}
	t.Fatal("wrong answer type")
	return netip.Addr{}
}

// Each child exits immediately after the answer, without Shutdown or Close.
func TestAndroidLeaseRestart(t *testing.T) {
	if home := os.Getenv("FLCLASHZT_TEST_DB"); home != "" {
		C.SetHomeDir(home)
		cfg, s, m := testDNS(t, "")
		stage := os.Getenv("FLCLASHZT_TEST_STAGE")
		if stage == "legacy" {
			store := cachefile.Cache().FakeIpStore()
			ip := netip.MustParseAddr("198.18.0.4")
			store.PutByIP(ip, "legacy.test")
			store.PutByHost("legacy.test", ip)
			store.PutByIP(ip.Next(), "incomplete.test")
			os.Exit(23)
		}
		if h, ok := m.FindHostByIP(netip.MustParseAddr("198.18.0.4")); !ok || h != "legacy.test" {
			t.Fatal("lost legacy pair")
		}
		if stage == "first" && cfg.FakeIPPool.Exist(netip.MustParseAddr("198.18.0.5")) {
			t.Fatal("imported torn pair")
		}
		for _, kind := range []uint16{wire.TypeA, wire.TypeAAAA} {
			record := filepath.Join(home, fmt.Sprint(kind))
			if stage != "first" {
				cached, err := os.ReadFile(record)
				if err != nil {
					t.Fatal(err)
				}
				if h, ok := m.FindHostByIP(netip.MustParseAddr(string(cached))); !ok || h != "first.test" {
					t.Fatal("missing before fresh query")
				}
			}
			a := testQuery(t, s, "first.test", kind)
			if stage == "first" {
				if err := os.WriteFile(record, []byte(a.String()), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				data, err := os.ReadFile(record)
				if err != nil || string(data) != a.String() {
					t.Fatal("lost mapping", err)
				}
				if h, ok := m.FindHostByIP(a); !ok || h != "first.test" {
					t.Fatal("reverse mismatch")
				}
				b := testQuery(t, s, "second.test", kind)
				if a == b {
					t.Fatal("early reuse")
				}
				if stage == "second" {
					if err := os.WriteFile(record+"-second", []byte(b.String()), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					data, err := os.ReadFile(record + "-second")
					if err != nil || string(data) != b.String() {
						t.Fatal("stale cursor")
					}
					c := testQuery(t, s, "third.test", kind)
					if c == a || c == b {
						t.Fatal("reused after second crash")
					}
				}
			}
		}
		if stage == "last" {
			if err := cachefile.Cache().Close(); err != nil {
				t.Fatal(err)
			}
			answer, err := s.ServeMsg(context.Background(), new(wire.Msg).SetQuestion("fail.test.", wire.TypeA))
			if !errors.Is(err, fakeip.ErrStorage) || answer != nil {
				t.Fatal("uncommitted answer", err)
			}
		}
		os.Exit(23)
	}
	home := t.TempDir()
	for _, stage := range []string{"legacy", "first", "second", "last"} {
		child := exec.Command(os.Args[0], "-test.run=^TestAndroidLeaseRestart$")
		child.Env = append(os.Environ(), "FLCLASHZT_TEST_DB="+home, "FLCLASHZT_TEST_STAGE="+stage)
		out, err := child.CombinedOutput()
		if err == nil || child.ProcessState.ExitCode() != 23 {
			t.Fatalf("%s: %v %s", stage, err, out)
		}
	}
}

func TestAndroidMemoryPolicy(t *testing.T) {
	home := t.TempDir()
	old := C.Path.HomeDir()
	defer C.SetHomeDir(old)
	C.SetHomeDir(home)
	_, s, m := testDNS(t, "profile:\n  store-fake-ip: false\n")
	a := testQuery(t, s, "one.test", wire.TypeA)
	for i := 0; i < 1200; i++ {
		testQuery(t, s, fmt.Sprintf("test%d.test", i), wire.TypeA)
	}
	D.ClearAll()
	_, next, n := testDNS(t, "profile:\n  store-fake-ip: false\n")
	n.PatchFrom(m)
	if h, ok := n.FindHostByIP(a); !ok || h != "one.test" || a != testQuery(t, next, "ONE.test", wire.TypeA) {
		t.Fatal("reload or premature eviction")
	}
	if err := n.FlushFakeIP(); err != nil {
		t.Fatal(err)
	}
	n.InsertHostByIP(a, "unrelated.test")
	if _, ok := n.FindHostByIP(a); ok {
		t.Fatal("ordinary mapping substituted for a fake address")
	}
	if _, err := os.Stat(C.Path.Cache()); !os.IsNotExist(err) {
		t.Fatal("memory policy wrote a cache")
	}
}
