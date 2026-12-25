package tunnel

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/dialer"
)

type offlineFinder struct{ dialer.RouteMonitor }

func (*offlineFinder) FindInterfaceName(netip.Addr) string { return "" }

func TestOfflineRetry(t *testing.T) {
	f := new(offlineFinder)
	old := dialer.DefaultInterfaceFinder.Load()
	dialer.DefaultInterfaceFinder.Store(f)
	defer dialer.DefaultInterfaceFinder.Store(old)
	for _, offline := range []bool{true, false} {
		f.SetOffline(offline)
		calls := 0
		_, err := retry(context.Background(), func(context.Context) (int, error) {
			calls++
			if calls == 1 {
				return 0, dialer.ErrNoRoute
			}
			return 1, nil
		}, nil)
		if offline && (calls != 1 || err == nil) || !offline && (calls != 2 || err != nil) {
			t.Fatal(offline, calls, err)
		}
	}
}
