package dialer

import (
	"errors"
	"net/netip"
	"sync/atomic"
)

var ErrNoRoute = errors.New("no default route")

// RouteMonitor belongs to one auto-detecting TUN listener. A nil channel
// means online (or not yet known). Closing the channel wakes every bind.
type RouteMonitor struct {
	resume atomic.Pointer[chan struct{}]
}

func (m *RouteMonitor) SetOffline(offline bool) {
	if offline {
		ch := make(chan struct{})
		m.resume.CompareAndSwap(nil, &ch)
	} else if ch := m.resume.Swap(nil); ch != nil {
		close(*ch)
	}
}

func (m *RouteMonitor) RouteResume() <-chan struct{} {
	if ch := m.resume.Load(); ch != nil {
		return *ch
	}
	return nil
}

func RouteResume() <-chan struct{} {
	if m, ok := DefaultInterfaceFinder.Load().(interface{ RouteResume() <-chan struct{} }); ok {
		return m.RouteResume()
	}
	return nil
}

// Still allow local DNS, loopback and LAN traffic without a default route.
func needsUplink(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedSpace.Contains(ip)
}

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
