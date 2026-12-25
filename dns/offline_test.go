package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	D "github.com/miekg/dns"
)

type offlineFinder struct{ dialer.RouteMonitor }

func (*offlineFinder) FindInterfaceName(netip.Addr) string { return "" }

type failingDNS chan struct{}

func (f failingDNS) Address() string  { return "test" }
func (f failingDNS) ResetConnection() {}
func (f failingDNS) ExchangeContext(context.Context, *D.Msg) (*D.Msg, error) {
	f <- struct{}{}
	return nil, dialer.ErrNoRoute
}

func TestOfflineDNSRetry(t *testing.T) {
	f := new(offlineFinder)
	old := dialer.DefaultInterfaceFinder.Load()
	dialer.DefaultInterfaceFinder.Store(f)
	defer dialer.DefaultInterfaceFinder.Store(old)
	for _, offline := range []bool{true, false} {
		f.SetOffline(offline)
		calls := make(failingDNS, 4)
		r := Resolver{main: []dnsClient{calls}}
		_, err := r.exchangeWithoutCache(context.Background(), new(D.Msg).SetQuestion("example.test.", D.TypeTXT))
		if err == nil {
			t.Fatal("unexpected success")
		}
		<-calls
		select {
		case <-calls:
			if offline {
				t.Fatal("retried while offline")
			}
		case <-time.After(300 * time.Millisecond):
			if !offline {
				t.Fatal("no retry after recovery")
			}
		}
	}
}
