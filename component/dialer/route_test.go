package dialer

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type testFinder struct{ RouteMonitor }

func (*testFinder) FindInterfaceName(netip.Addr) string { return "" }

func TestOfflineRoutes(t *testing.T) {
	f := new(testFinder)
	old := DefaultInterfaceFinder.Load()
	DefaultInterfaceFinder.Store(f)
	defer DefaultInterfaceFinder.Store(old)
	if RouteResume() != nil {
		t.Fatal("paused before monitor notification")
	}
	for i := 0; i < 2; i++ {
		f.SetOffline(true)
		wake := RouteResume()
		f.SetOffline(true)
		if wake == nil || wake != RouteResume() {
			t.Fatal("lost wake channel")
		}
		for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "fe80::1", "fd00::1", "100.64.1.1", "224.0.0.251"} {
			if needsUplink(netip.MustParseAddr(ip)) {
				t.Fatal(ip)
			}
		}
		for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
			addr := netip.AddrPortFrom(netip.MustParseAddr(ip), 53)
			if _, _, err := listenConfig("udp", ":0", addr, option{}); !errors.Is(err, ErrNoRoute) {
				t.Fatal(err)
			}
			if _, err := dialContext(context.Background(), "tcp", addr.Addr(), "53", option{}); !errors.Is(err, ErrNoRoute) {
				t.Fatal(err)
			}
		}
		f.SetOffline(false)
		select {
		case <-wake:
		default:
			t.Fatal("bind still waiting")
		}
		if RouteResume() != nil {
			t.Fatal("stale pause")
		}
	}
}
