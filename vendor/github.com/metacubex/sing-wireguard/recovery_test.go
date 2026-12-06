package wireguard

import (
	"context"
	M "github.com/metacubex/sing/common/metadata"
	"net"
	"testing"
)

type recoveryDialer struct{}

func (recoveryDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, dst.String())
}
func (recoveryDialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp", "127.0.0.1:0")
}
func TestResetTransportIndependent(t *testing.T) {
	a := NewClientBind(context.Background(), nil, recoveryDialer{}, false, M.Socksaddr{}.AddrPort(), [3]byte{})
	b := NewClientBind(context.Background(), nil, recoveryDialer{}, false, M.Socksaddr{}.AddrPort(), [3]byte{})
	a.Open(0)
	b.Open(0)
	defer a.Close()
	defer b.Close()
	old, err := a.connect()
	if err != nil {
		t.Fatal(err)
	}
	other, err := b.connect()
	if err != nil {
		t.Fatal(err)
	}
	a.ResetTransport()
	if !old.closed.Load() {
		t.Fatal("old socket remains open")
	}
	fresh, err := a.connect()
	if err != nil {
		t.Fatal(err)
	}
	if fresh == old || fresh.closed.Load() {
		t.Fatal("socket was not recreated")
	}
	still, err := b.connect()
	if err != nil || still != other || other.closed.Load() {
		t.Fatal("other tunnel disturbed")
	}
}
