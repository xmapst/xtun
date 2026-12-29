package monitor

import (
	"io"
	"net"
	"testing"

	"github.com/xmapst/xtun/internal/inbound"
)

type partialConn struct {
	net.Conn
	read, written int
}

func (c partialConn) Read([]byte) (int, error)  { return c.read, io.ErrUnexpectedEOF }
func (c partialConn) Write([]byte) (int, error) { return c.written, io.ErrShortWrite }

func TestTrafficPartialIO(t *testing.T) {
	manager := New()
	_, tracked := manager.Track(t.Context(), "tcp", inbound.Metadata{TraceID: 1, Entry: "tun"})
	client := tracked.CountInbound(partialConn{read: 7, written: 2})
	target := tracked.CountOutbound(partialConn{read: 5, written: 3})
	buf := make([]byte, 10)
	for _, conn := range []net.Conn{client, target} {
		if _, err := conn.Read(buf); err != io.ErrUnexpectedEOF {
			t.Fatalf("read error = %v", err)
		}
		if _, err := conn.Write(buf); err != io.ErrShortWrite {
			t.Fatalf("write error = %v", err)
		}
	}
	tracked.Finish()
	want := Traffic{InboundRX: 7, InboundTX: 2, OutboundRX: 5, OutboundTX: 3}
	if totals := manager.Totals(); totals != want.summary() {
		t.Fatalf("totals = %+v, want %+v", totals, want.summary())
	}
	snapshot := manager.Snapshot(true)
	if len(snapshot.Connections) != 1 || snapshot.Connections[0].Traffic != want {
		t.Fatalf("history = %+v", snapshot.Connections)
	}
	for _, path := range manager.Paths() {
		expected := Traffic{}
		if path.ID == "tun" {
			expected = want
		}
		if path.Traffic != expected || path.Active != 0 {
			t.Fatalf("unexpected path %+v", path)
		}
	}
}
