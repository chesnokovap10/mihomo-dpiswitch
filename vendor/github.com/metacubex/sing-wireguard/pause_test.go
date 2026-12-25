package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/wireguard-go/conn"
)

type pauseDialer struct {
	recoveryDialer
	opened chan net.PacketConn
}

func (d pauseDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	pc, err := d.recoveryDialer.ListenPacket(ctx, dst)
	if err == nil {
		d.opened <- pc
	}
	return pc, err
}

func TestOfflineBind(t *testing.T) {
	for _, resume := range []bool{false, true} {
		d := pauseDialer{opened: make(chan net.PacketConn, 2)}
		b := NewClientBind(context.Background(), nil, d, false, netip.AddrPort{}, [3]byte{})
		wake := make(chan struct{})
		waiting := make(chan struct{}, 1)
		var online atomic.Bool
		b.RouteResume = func() <-chan struct{} {
			if online.Load() {
				return nil
			}
			select {
			case waiting <- struct{}{}:
			default:
			}
			return wake
		}
		b.Open(0)
		defer b.Close()
		done := make(chan error, 1)
		go func() {
			_, err := b.receive([][]byte{make([]byte, 128)}, make([]int, 1), make([]conn.Endpoint, 1))
			done <- err
		}()
		select {
		case <-waiting:
		case <-time.After(time.Second):
			t.Fatal("not waiting")
		}
		if err := b.Send([][]byte{{1}}, Endpoint(netip.MustParseAddrPort("127.0.0.1:10000"))); err != nil {
			t.Fatal(err)
		}
		b.ResetTransport()
		if len(d.opened) != 0 {
			t.Fatal("opened UDP offline")
		}
		if resume {
			online.Store(true)
			close(wake)
			select {
			case pc := <-d.opened:
				c, err := net.Dial("udp", pc.LocalAddr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if _, err = c.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("not resumed")
			}
		} else {
			b.Close()
		}
		select {
		case err := <-done:
			if resume && err != nil || !resume && err != net.ErrClosed {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("receive stuck")
		}
	}
}
