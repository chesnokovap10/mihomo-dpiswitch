package hostpolicy

import (
	"fmt"
	"net/netip"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/resolver/hosts"
	C "github.com/metacubex/mihomo/constant"
)

var lookupSystemHosts = hosts.LookupStaticHostStrict

// CaptureSystemHosts retains the first protected name even if sniffing replaces
// Host or Pure clears it. A failed read is retained as a direct-only error.
func CaptureSystemHosts(m *C.Metadata) {
	if !resolver.SystemHostsDirectOnly {
		return
	}
	name := m.SystemHostsName
	if name == "" {
		name = m.Host
	}
	if name == "" {
		name = m.SystemHostsLookupName
	}
	if name == "" {
		name = m.SniffHost
	}
	if name == "" {
		return
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return
	}
	ips, err := lookupSystemHosts(name)
	if err != nil {
		m.SystemHostsError = err.Error()
		return
	}
	if len(ips) > 0 {
		m.SystemHostsName = name
		// The snapshot is not replaced by an empty result on a later lookup.
		m.SystemHostsIPs = ips
	}
}

// DirectSystemHosts is the final authority for every direct adapter, including
// direct-split and a DIRECT selected by a fallback group. No DNS retry is
// allowed to replace a hosts pin. Never mutate the caller's routing metadata.
func DirectSystemHosts(m *C.Metadata) (*C.Metadata, bool, error) {
	if !resolver.SystemHostsDirectOnly {
		return m, false, nil
	}
	copyM := m.Clone()
	CaptureSystemHosts(copyM)
	if copyM.SystemHostsError != "" {
		return nil, false, fmt.Errorf("direct system hosts guard: %s", copyM.SystemHostsError)
	}
	if len(copyM.SystemHostsIPs) == 0 {
		return copyM, false, nil
	}
	var chosen netip.Addr
	for _, ip := range copyM.SystemHostsIPs {
		if ip.Is4() {
			chosen = ip
			break
		}
		if !resolver.DisableIPv6 {
			chosen = ip
		}
	}
	if !chosen.IsValid() {
		return nil, true, fmt.Errorf("system hosts pin has no enabled address family")
	}
	copyM.Host = ""
	copyM.DstIP = chosen
	copyM.DNSMode = C.DNSHosts
	return copyM, true, nil
}
