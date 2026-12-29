package mixed

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/session"
)

func startSOCKS5(t *testing.T, host string, auth bool) (net.Conn, *monitor.Manager) {
	t.Helper()
	conn, manager := startMixed(t, host)
	hello, reply := []byte{5, 1, 0}, []byte{5, 0}
	if auth {
		hello, reply = []byte{5, 1, 2, 1, 1, 'u', 1, 'p'}, []byte{5, 2, 1, 0}
	}
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	checkReply(t, conn, reply)
	return conn, manager
}

func startMixed(t *testing.T, host string) (*net.TCPConn, *monitor.Manager) {
	t.Helper()
	server, err := New(net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	manager := monitor.New()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, session.New(&net.Dialer{}, manager, "", ""))
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("Mixed 未能及时退出")
		}
	})
	conn, err := net.Dial("tcp", server.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn.(*net.TCPConn), manager
}

func testUDP(t *testing.T, host string) *net.UDPConn {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn
}

func checkReply(t *testing.T, conn net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("TCP reply = %x, %v, want %x", got, err, want)
	}
}

func associate(t *testing.T, conn net.Conn, request []byte) *net.UDPAddr {
	t.Helper()
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	local := conn.LocalAddr().(*net.TCPAddr)
	want := []byte{5, 0, 0, 1}
	ip := local.IP.To4()
	if ip == nil {
		want[3] = 4
		ip = local.IP.To16()
	}
	checkReply(t, conn, append(want, ip...))
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		t.Fatal(err)
	}
	if port == [2]byte{} {
		t.Fatal("UDP relay port is zero")
	}
	return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port[:]))}
}

func udpHeader(target *net.UDPConn) []byte {
	addr := target.LocalAddr().(*net.UDPAddr)
	header := []byte{0, 0, 0, 1}
	ip := addr.IP.To4()
	if ip == nil {
		header[3] = 4
		ip = addr.IP.To16()
	}
	return binary.BigEndian.AppendUint16(append(header, ip...), uint16(addr.Port))
}

func sendUDP(t *testing.T, conn *net.UDPConn, addr *net.UDPAddr, packet []byte) {
	t.Helper()
	if _, err := conn.WriteToUDP(packet, addr); err != nil {
		t.Fatal(err)
	}
}

func receiveUDP(t *testing.T, conn *net.UDPConn, want []byte) *net.UDPAddr {
	t.Helper()
	buf := make([]byte, 65535)
	n, from, err := conn.ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("UDP packet = %x, %v, want %x", buf[:n], err, want)
	}
	return from
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	control, manager := startSOCKS5(t, "127.0.0.1", false)
	client := testUDP(t, "127.0.0.1")
	target := testUDP(t, "127.0.0.1")
	other := testUDP(t, "localhost")
	relay := associate(t, control, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})

	header := udpHeader(target)
	domain := []byte{0, 0, 0, 3, 9}
	domain = append(domain, "localhost"...)
	domain = binary.BigEndian.AppendUint16(domain, uint16(other.LocalAddr().(*net.UDPAddr).Port))
	sendUDP(t, client, relay, append(header, "first"...))
	sendUDP(t, client, relay, append(domain, "second"...))
	sendUDP(t, client, relay, header)
	upstream := receiveUDP(t, target, []byte("first"))
	if from := receiveUDP(t, target, nil); from.AddrPort() != upstream.AddrPort() {
		t.Fatal("同一目标使用了不同的出站套接字")
	}
	remote := receiveUDP(t, other, []byte("second"))
	sendUDP(t, other, remote, []byte("one"))
	if from := receiveUDP(t, client, append(udpHeader(other), "one"...)); from.AddrPort() != relay.AddrPort() {
		t.Fatalf("UDP reply from %v, want %v", from, relay)
	}
	sendUDP(t, target, upstream, []byte("two"))
	receiveUDP(t, client, append(header, "two"...))

	snapshot := waitForTraffic(t, manager, false, monitor.Traffic{
		InboundRX: 11, InboundTX: 6, OutboundRX: 6, OutboundTX: 11,
	})
	if len(snapshot.Connections) != 2 || snapshot.Upload != 11 || snapshot.Download != 6 {
		t.Fatalf("unexpected stats %+v", snapshot)
	}
	for _, c := range snapshot.Connections {
		if c.Protocol != "socks5" || c.Network != "udp" || c.Source != client.LocalAddr().String() {
			t.Fatalf("unexpected session %+v", c)
		}
		if c.Path != "mixed" || c.AssociationID == 0 || c.Remote == "" || c.Traffic.InboundTX != 3 {
			t.Fatalf("unexpected path or traffic %+v", c)
		}
		if c.Destination == target.LocalAddr().String() {
			manager.Disconnect(c.ID)
		}
	}
	sendUDP(t, other, remote, []byte("still open"))
	receiveUDP(t, client, append(udpHeader(other), "still open"...))

	_ = control.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if len(manager.Snapshot(false).Connections) == 0 {
			rebound, err := net.ListenUDP("udp", relay)
			if err == nil {
				_ = rebound.Close()
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("TCP 关闭后仍有 UDP 会话或中继端口未释放")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSOCKS5UDPSourceAndHeader(t *testing.T) {
	control, _ := startSOCKS5(t, "127.0.0.1", false)
	client := testUDP(t, "127.0.0.1")
	otherPort := testUDP(t, "127.0.0.1")
	otherIP := testUDP(t, "127.0.0.2")
	target := testUDP(t, "127.0.0.1")
	relay := associate(t, control, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	header := udpHeader(target)
	for _, packet := range [][]byte{
		{0, 0, 0}, {0, 0, 0, 3, 0, 0, 1}, {0, 0, 0, 3, 4, 'a'},
		{0, 0, 0, 4, 1}, {0, 0, 0, 7, 1}, {0, 0, 0, 1, 127, 0, 0, 1, 0, 0},
		append([]byte{1, 0, 0}, header[3:]...), append([]byte{0, 0, 1}, header[3:]...),
	} {
		sendUDP(t, otherPort, relay, packet)
	}
	sendUDP(t, otherIP, relay, append(header, "wrong IP"...))
	sendUDP(t, client, relay, append(header, "valid"...))
	receiveUDP(t, target, []byte("valid"))
	sendUDP(t, otherPort, relay, append(header, "wrong port"...))
	sendUDP(t, client, relay, append(header, "valid again"...))
	receiveUDP(t, target, []byte("valid again"))
}

func TestSOCKS5UDPIPv6(t *testing.T) {
	control, _ := startSOCKS5(t, "::1", true)
	client := testUDP(t, "::1")
	other := testUDP(t, "::1")
	target := testUDP(t, "::1")
	// 用户名密码子协商和带指定源端口的 UDP ASSOCIATE。
	request := []byte{5, 3, 0, 4}
	request = append(request, net.IPv6loopback...)
	request = binary.BigEndian.AppendUint16(request, uint16(client.LocalAddr().(*net.UDPAddr).Port))
	relay := associate(t, control, request)
	header := udpHeader(target)
	sendUDP(t, other, relay, append(header, "wrong port"...))
	sendUDP(t, client, relay, append(header, "hello"...))
	upstream := receiveUDP(t, target, []byte("hello"))
	sendUDP(t, target, upstream, []byte("world"))
	receiveUDP(t, client, append(header, "world"...))
}
