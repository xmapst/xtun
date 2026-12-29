package tun_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/inbound/tun"
	"github.com/xmapst/xtun/internal/mipstack"
)

// stackDevice connects the inlet to a peer without opening a kernel TUN.
type stackDevice struct{ *mipstack.Stack }

func (d stackDevice) Read(p []byte) (int, error) {
	var sizes [1]int
	_, err := d.Stack.Read([][]byte{p}, sizes[:], 0)
	return sizes[0], err
}

func (d stackDevice) Write(p []byte) (int, error) {
	if _, err := d.Stack.Write([][]byte{p}, 0); err != nil {
		return 0, err
	}
	return len(p), nil
}

type testHandler func(string, inbound.Metadata, net.Conn) error

func (h testHandler) HandleConn(_ context.Context, s inbound.ConnSession) error {
	return h("tcp", s.Metadata, s.Conn)
}

func (h testHandler) HandlePacket(_ context.Context, s inbound.PacketSession) error {
	return h("udp", s.Metadata, s.Conn)
}

func startTUN(t *testing.T, source netip.Addr, mtu uint32, h testHandler) (*mipstack.Stack, context.Context, func()) {
	t.Helper()
	peer, err := mipstack.New(mipstack.Config{
		MTU:            mtu,
		LocalAddresses: []netip.Prefix{netip.PrefixFrom(source, source.BitLen())},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	if err = peer.Start(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	entry := tun.New(stackDevice{peer}, mtu)
	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = entry.Run(ctx, h)
		close(done)
	}()
	stop := func() {
		t.Helper()
		cancel()
		select {
		case <-done:
			if runErr != nil {
				t.Errorf("Run returned %v", runErr)
			}
		case <-time.After(3 * time.Second):
			_ = entry.Close()
			t.Error("Run blocked during shutdown")
		}
	}
	t.Cleanup(stop)
	return peer, ctx, stop
}

func TestTransparentForwarding(t *testing.T) {
	for _, family := range []struct {
		name, source, destination string
		mtu                       uint32
	}{
		{"IPv4", "192.0.2.1:40000", "198.51.100.1:8080", 1500},
		{"IPv4/MTU576", "192.0.2.1:40000", "198.51.100.1:8080", 576},
		{"IPv6", "[2001:db8::1]:40000", "[2001:db8:1::1]:8080", 1500},
	} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(family.name+"/"+network, func(t *testing.T) {
				source := netip.MustParseAddrPort(family.source)
				destination := netip.MustParseAddrPort(family.destination)
				const request = "request"
				const response = "response"
				handler := func(kind string, meta inbound.Metadata, conn net.Conn) error {
					if kind != network || meta.Source != source || meta.Destination != destination.String() ||
						meta.Protocol != "tun" || meta.Entry != "tun" || meta.TraceID == 0 {
						t.Errorf("unexpected %s metadata %+v", kind, meta)
					}
					if local, remote := conn.LocalAddr(), conn.RemoteAddr(); fmt.Sprint(local) != destination.String() || fmt.Sprint(remote) != source.String() {
						t.Errorf("unexpected endpoints %v -> %v", remote, local)
					}
					if network == "tcp" {
						body, err := io.ReadAll(conn)
						if err != nil || string(body) != request {
							return fmt.Errorf("TCP request = %q, %v", body, err)
						}
						if _, err = io.WriteString(conn, response); err != nil {
							return err
						}
						half, ok := conn.(interface{ CloseWrite() error })
						if !ok {
							return errors.New("accepted TCP connection lacks CloseWrite")
						}
						return half.CloseWrite()
					}
					var buf [64]byte
					for _, want := range []string{request, "another datagram"} {
						n, err := conn.Read(buf[:])
						if err != nil || string(buf[:n]) != want {
							return fmt.Errorf("UDP request = %q, %v, want %q", buf[:n], err, want)
						}
						if _, err = io.WriteString(conn, want); err != nil {
							return err
						}
					}
					return nil
				}
				peer, ctx, _ := startTUN(t, source.Addr(), family.mtu, func(kind string, meta inbound.Metadata, conn net.Conn) error {
					err := handler(kind, meta, conn)
					if err != nil {
						t.Error(err)
					}
					return err
				})
				dial := peer.DialTCP
				if network == "udp" {
					dial = peer.DialUDP
				}
				client, err := dial(ctx, network, source, destination)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				deadline, _ := ctx.Deadline()
				if err := client.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(client, request); err != nil {
					t.Fatal(err)
				}
				if network == "tcp" {
					if err := client.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
						t.Fatal(err)
					}
					if got, err := io.ReadAll(client); err != nil || string(got) != response {
						t.Fatalf("TCP response = %q, %v", got, err)
					}
					return
				}
				if _, err := io.WriteString(client, "another datagram"); err != nil {
					t.Fatal(err)
				}
				var buf [64]byte
				for _, want := range []string{request, "another datagram"} {
					if n, err := client.Read(buf[:]); err != nil || string(buf[:n]) != want {
						t.Fatalf("UDP response = %q, %v, want %q", buf[:n], err, want)
					}
				}
			})
		}
	}
}

func TestCancellationClosesTUNAndSession(t *testing.T) {
	source := netip.MustParseAddrPort("192.0.2.1:40000")
	destination := netip.MustParseAddrPort("198.51.100.1:8080")
	ready := make(chan struct{})
	sessionResult := make(chan error, 1)
	peer, ctx, stop := startTUN(t, source.Addr(), 1500, func(_ string, _ inbound.Metadata, conn net.Conn) error {
		var buf [16]byte
		if _, err := conn.Read(buf[:]); err != nil {
			return err
		}
		close(ready)
		_, err := conn.Read(buf[:])
		sessionResult <- err
		return err
	})
	client, err := peer.DialUDP(ctx, "udp", source, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := io.WriteString(client, "open session"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("UDP handler did not start")
	}
	stop()
	select {
	case err := <-sessionResult:
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			t.Fatalf("pending UDP read returned %v, want a closed connection", err)
		}
	default:
		t.Fatal("Run returned before the session handler")
	}
	if _, err := peer.Write(nil, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("device write returned %v after shutdown, want os.ErrClosed", err)
	}
}
