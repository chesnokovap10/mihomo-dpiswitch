package statistic

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

// Only the detailed API expands these counters. Transport, routing and the
// controller's compact snapshot keep their original association semantics.
const udpPeerLimit = 4096

var udpPeerCount atomic.Int64
var udpPeerClock atomic.Int64

type udpPeer struct {
	id          string
	start       time.Time
	seen        int64
	up, down    int64
	host, sniff string
}
type udpPeers struct {
	sync.Mutex
	entries  map[netip.AddrPort]*udpPeer
	closed   bool
	overflow udpPeer
}

func (p *udpPeers) count(addr net.Addr, up, down int64) {
	p.countNamed(addr, up, down, "", "")
}

func (p *udpPeers) countNamed(addr net.Addr, up, down int64, host, sniff string) {
	if up <= 0 && down <= 0 && host == "" && sniff == "" {
		return
	}
	a, ok := addr.(*net.UDPAddr)
	if !ok || a == nil || !a.AddrPort().IsValid() {
		return
	}
	key := a.AddrPort()
	key = netip.AddrPortFrom(key.Addr().Unmap(), key.Port())
	now := udpPeerClock.Load()
	p.Lock()
	defer p.Unlock()
	if p.closed {
		return
	}
	e := p.entries[key]
	if e == nil {
		if udpPeerCount.Add(1) > udpPeerLimit {
			udpPeerCount.Add(-1)
			e = &p.overflow
			if e.start.IsZero() {
				e.start = time.Now()
			}
		} else {
			if p.entries == nil {
				p.entries = make(map[netip.AddrPort]*udpPeer)
			}
			e = &udpPeer{id: utils.NewUUIDV4().String(), start: time.Now()}
			p.entries[key] = e
		}
	}
	e.seen = now
	e.up += up
	e.down += down
	if e != &p.overflow && host != "" {
		e.host, e.sniff = host, sniff
	}
}

func (ut *udpTracker) RecordPeerMetadata(addr *net.UDPAddr, m *C.Metadata) {
	if addr != nil {
		ut.peers.countNamed(addr, 0, 0, m.Host, m.SniffHost)
	}
}

func (p *udpPeers) close() {
	p.Lock()
	defer p.Unlock()
	if !p.closed {
		udpPeerCount.Add(-int64(len(p.entries)))
	}
	p.closed = true
	p.entries = nil
}

func (p *udpPeers) expire() {
	now := udpPeerClock.Load()
	p.Lock()
	defer p.Unlock()
	if !p.overflow.start.IsZero() && now-p.overflow.seen >= 60 {
		p.overflow = udpPeer{}
	}
	for k, e := range p.entries {
		if now-e.seen >= 60 {
			delete(p.entries, k)
			udpPeerCount.Add(-1)
		}
	}
}

func (ut *udpTracker) detailed() []*TrackerInfo {
	p := &ut.peers
	p.Lock()
	defer p.Unlock()
	rows := make([]*TrackerInfo, 0, len(p.entries)+1)
	makeRow := func(key netip.AddrPort, e *udpPeer, overflow bool) {
		// Copy metadata: the shared transport's first destination is not a peer's.
		meta := ut.Metadata.Clone()
		meta.Host, meta.SniffHost, meta.RemoteDst = "", "", ""
		meta.Host, meta.SniffHost = e.host, e.sniff
		meta.DstIP, meta.DstPort = key.Addr(), key.Port()
		r := TrackerInfo{UUID: ut.UUID, Metadata: meta, Chain: ut.Chain, ProviderChain: ut.ProviderChain, Rule: ut.Rule, RulePayload: ut.RulePayload}
		r.UDPAssociation = ut.ID()
		r.UDPOverflow = overflow
		r.PeerID = ut.ID() + "-" + e.id
		if overflow {
			r.PeerID = ut.ID()
		}
		r.Start = e.start
		r.UploadTotal.Store(e.up)
		r.DownloadTotal.Store(e.down)
		rows = append(rows, &r)
	}
	now := udpPeerClock.Load()
	for key, e := range p.entries {
		if now-e.seen >= 60 {
			delete(p.entries, key)
			udpPeerCount.Add(-1)
			continue
		}
		makeRow(key, e, false)
	}
	if !p.overflow.start.IsZero() && now-p.overflow.seen < 60 {
		makeRow(netip.AddrPort{}, &p.overflow, true)
	}
	return rows
}
