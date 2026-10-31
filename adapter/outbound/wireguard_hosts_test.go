package outbound

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type tunnelHostsResolver struct{ resolver.Resolver }

func (tunnelHostsResolver) Invalid() bool { return true }
func (tunnelHostsResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("203.0.113.19")}, nil
}
func (r tunnelHostsResolver) LookupIPv4(c context.Context, s string) ([]netip.Addr, error) {
	return r.LookupIP(c, s)
}

func TestWireGuardHostsPolicyReResolvesPinnedUDP(t *testing.T) {
	w := &WireGuard{Base: NewBase(BaseOption{Prefer: C.IPv4Only}), option: WireGuardOption{IgnoreSystemHosts: true}, resolver: tunnelHostsResolver{}}
	m := &C.Metadata{Host: "protected.example", DstIP: netip.MustParseAddr("192.0.2.19"), SystemHostsName: "protected.example", SystemHostsIPs: []netip.Addr{netip.MustParseAddr("192.0.2.19")}}
	if err := w.ResolveUDP(context.Background(), m); err != nil || m.DstIP.String() != "203.0.113.19" {
		t.Fatalf("tunnel retained hosts address: %+v %v", m, err)
	}
	if m.SystemHostsIPs[0].String() != "192.0.2.19" {
		t.Fatal("remote resolution destroyed the DIRECT pin")
	}
	w.resolver = nil
	if err := w.ResolveUDP(context.Background(), m); err == nil {
		t.Fatal("tunnel fell back to OS DNS")
	}
	literal := &C.Metadata{DstIP: netip.MustParseAddr("192.0.2.19")}
	if err := w.ResolveUDP(context.Background(), literal); err != nil || literal.DstIP.String() != "192.0.2.19" {
		t.Fatalf("literal IP requires no DNS: %v", err)
	}
}
