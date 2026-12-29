package mixed

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
)

const maxUDPFlows = 1024

func (h *handshake) serveUDP(ctx context.Context, handler inbound.Handler) error {
	// 使用实际 TCP 本地地址，避免向客户端返回通配地址或 PROXY 头中的地址。
	local := h.client.LocalAddr().(*net.TCPAddr)
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		return h.fail(1)
	}
	defer relay.Close()
	bound := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	reply := appendSOCKS5Address([]byte{5, 0, 0}, bound)
	if _, err := h.client.Write(reply); err != nil {
		return err
	}
	slog.Debug("socks5 udp associated", slog.Uint64("trace_id", h.session.TraceID),
		slog.String("source", h.udpClient.String()), slog.String("relay", bound.String()))

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = relay.Close() })
	defer stop()

	// 控制连接关闭时结束整个关联，单个目标的拨号或转发失败只结束该目标的会话。
	var sessions sync.WaitGroup
	sessions.Go(func() {
		_, _ = io.Copy(io.Discard, h.reader)
		cancel()
	})
	err = h.relayUDP(ctx, handler, relay, &sessions)
	cancel()
	_ = h.client.Close()
	sessions.Wait()
	return err
}

func (h *handshake) relayUDP(ctx context.Context, handler inbound.Handler, relay *net.UDPConn, sessions *sync.WaitGroup) error {
	client := h.udpClient
	var mu sync.Mutex
	flows := make(map[string]*udpFlow)
	buf := make([]byte, 65535)
	for {
		n, source, err := relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if source.Addr().Unmap() != client.Addr() || (client.Port() != 0 && source.Port() != client.Port()) {
			continue
		}
		destination, payload := parseSOCKS5Packet(buf[:n])
		if destination == "" {
			continue
		}
		// 端口为零时，仅首个有效报文可以确定客户端端口。
		if client.Port() == 0 {
			client = source
		}

		mu.Lock()
		flow := flows[destination]
		if flow == nil {
			if len(flows) >= maxUDPFlows {
				mu.Unlock()
				continue
			}
			flow = newUDPFlow(ctx, relay, client)
			// 出站地址确定前，保留请求中的目标地址作为回包头。
			flow.header = bytes.Clone(buf[:n-len(payload)])
			flows[destination] = flow
			meta := h.session.Metadata
			meta.StartTrace()
			meta.Source = client
			meta.Destination = destination
			// PROXY 声明属于 TCP 控制连接，UDP 报文由中继直接接收。
			meta.Proxied = false
			meta.AssociationID = h.session.TraceID
			slog.Debug("socks5 udp session requested", slog.Uint64("trace_id", meta.TraceID),
				slog.Uint64("association_id", h.session.TraceID), slog.String("source", client.String()),
				slog.String("destination", destination))
			sessions.Go(func() {
				err := handler.HandlePacket(ctx, inbound.PacketSession{Metadata: meta, Conn: flow, OnDial: flow.setRemote})
				mu.Lock()
				delete(flows, destination)
				mu.Unlock()
				_ = flow.Close()
				if err != nil && ctx.Err() == nil {
					slog.Warn("socks5 udp session failed", slog.Uint64("trace_id", meta.TraceID),
						slog.String("destination", destination), slog.String("error", err.Error()))
				}
			})
		}
		mu.Unlock()
		// UDP 允许丢包，单个目标的队列满时继续处理其他目标。
		select {
		case flow.packets <- bytes.Clone(payload):
		default:
		}
	}
}

func parseSOCKS5Packet(packet []byte) (string, []byte) {
	// RSV 和 FRAG 均须为零。
	if len(packet) < 5 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", nil
	}
	size := socks5AddressSize(packet[3], packet[4])
	end := 4 + size + 2
	if size == 0 || len(packet) < end {
		return "", nil
	}
	host, port := socks5Address(packet[3], packet[4:end])
	if port == 0 {
		return "", nil
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), packet[end:]
}

// udpFlow 将同一目标的报文交给公共 UDP 会话处理器。各目标共用 relay，
// 关闭和读写截止时间只作用于当前会话。
type udpFlow struct {
	ctx     context.Context
	cancel  context.CancelFunc
	relay   *net.UDPConn
	client  netip.AddrPort
	packets chan []byte
	header  []byte

	mu            sync.Mutex
	readTimer     *time.Timer
	writeDeadline time.Time
}

func newUDPFlow(ctx context.Context, relay *net.UDPConn, client netip.AddrPort) *udpFlow {
	ctx, cancel := context.WithCancel(ctx)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	return &udpFlow{
		ctx: ctx, cancel: cancel, relay: relay, client: client,
		packets: make(chan []byte, 16), readTimer: timer,
	}
}

func (f *udpFlow) setRemote(addr net.Addr) {
	remote, err := netip.ParseAddrPort(addr.String())
	if err == nil {
		f.header = appendSOCKS5Address([]byte{0, 0, 0}, remote)
	}
}

func (f *udpFlow) Read(p []byte) (int, error) {
	select {
	case <-f.ctx.Done():
		return 0, net.ErrClosed
	case <-f.readTimer.C:
		return 0, os.ErrDeadlineExceeded
	case packet := <-f.packets:
		return copy(p, packet), nil
	}
}

func (f *udpFlow) Write(p []byte) (int, error) {
	f.mu.Lock()
	deadline := f.writeDeadline
	f.mu.Unlock()
	if f.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if !deadline.IsZero() && time.Now().After(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	packet := append(f.header[:len(f.header):len(f.header)], p...)
	if _, err := f.relay.WriteToUDPAddrPort(packet, f.client); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *udpFlow) Close() error {
	f.cancel()
	f.readTimer.Stop()
	return nil
}

func (f *udpFlow) LocalAddr() net.Addr  { return f.relay.LocalAddr() }
func (f *udpFlow) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(f.client) }

func (f *udpFlow) SetDeadline(t time.Time) error {
	_ = f.SetReadDeadline(t)
	return f.SetWriteDeadline(t)
}

func (f *udpFlow) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		f.readTimer.Stop()
	} else {
		f.readTimer.Reset(time.Until(t))
	}
	return nil
}

func (f *udpFlow) SetWriteDeadline(t time.Time) error {
	f.mu.Lock()
	f.writeDeadline = t
	f.mu.Unlock()
	return nil
}
