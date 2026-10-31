package statistic

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

func TestUDPPeers(t *testing.T) {
	udpPeerClock.Store(100)
	u := &udpTracker{TrackerInfo: &TrackerInfo{UUID: utils.NewUUIDV4(), Metadata: &C.Metadata{NetWork: C.UDP, Host: "first.example"}}}
	defer u.peers.close()
	a := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1000"))
	b := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:2000"))
	u.peers.count(a, 10, 20)
	u.peers.count(b, 30, 40)
	u.RecordPeerMetadata(a, &C.Metadata{Host: "first.example", SniffHost: "first.example"})
	rows := u.detailed()
	if len(rows) != 2 {
		t.Fatalf("rows: %d", len(rows))
	}
	var up, down int64
	ids := map[string]bool{}
	for _, r := range rows {
		up += r.UploadTotal.Load()
		down += r.DownloadTotal.Load()
		if len(r.PeerID) != 73 || r.UDPAssociation != u.ID() {
			t.Fatal("bad peer metadata")
		}
		if r.Metadata.DstIP == a.AddrPort().Addr() {
			if r.Metadata.Host != "first.example" {
				t.Fatal("lost UDP domain")
			}
		} else if r.Metadata.Host != "" {
			t.Fatal("domain leaked to another peer")
		}
		ids[r.PeerID] = true
	}
	if up != 40 || down != 60 || len(ids) != 2 {
		t.Fatal("wrong totals or IDs")
	}
	udpPeerClock.Store(159)
	if len(u.detailed()) != 2 {
		t.Fatal("expired too early")
	}
	udpPeerClock.Store(160)
	u.peers.expire()
	if len(u.detailed()) != 0 {
		t.Fatal("did not expire")
	}
	u.peers.close()
	u.peers.count(a, 1, 1)
	if len(u.detailed()) != 0 {
		t.Fatal("resurrected closed association")
	}
	udpPeerClock.Store(time.Now().Unix())
}

func TestUDPPeerLimit(t *testing.T) {
	p := udpPeers{}
	defer p.close()
	for i := 0; i < udpPeerLimit+10; i++ {
		p.count(net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i+1))), 1, 2)
	}
	if len(p.entries) != udpPeerLimit || p.overflow.up != 10 || p.overflow.down != 20 {
		t.Fatal("limit lost traffic")
	}
}

func BenchmarkUDPPeerCount(b *testing.B) {
	p := udpPeers{}
	defer p.close()
	a := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234"))
	p.count(a, 1, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.count(a, 0, 1400)
	}
}
