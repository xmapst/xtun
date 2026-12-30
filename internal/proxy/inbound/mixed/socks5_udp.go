package mixed

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/internal/socks5"
)

const maxUDPFlows = 1024

func (h *handshake) serveUDP(ctx context.Context, handler inbound.Handler) error {
	// 使用实际 TCP 本地地址，避免向客户端返回通配地址或 PROXY 头中的地址。
	local := h.client.LocalAddr().(*net.TCPAddr)
	packet, err := sockets.ListenPacket(ctx, "udp", netip.AddrPortFrom(local.AddrPort().Addr(), 0).String())
	if err != nil {
		return h.fail(1)
	}
	relay := packet.(*net.UDPConn)
	defer relay.Close()
	bound := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	reply := socks5.AppendAddrPort([]byte{5, 0, 0}, bound)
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
		address, payload := socks5.ParsePacket(buf[:n])
		if address.Port == 0 {
			continue
		}
		destination := address.String()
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
				err := handler.HandlePacket(ctx, inbound.PacketSession{Metadata: meta, Conn: flow, OnSource: flow.setSource})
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

func (f *udpFlow) setSource(addr net.Addr) {
	switch source := addr.(type) {
	case *net.UDPAddr:
		f.header = socks5.AppendAddrPort(f.header[:3], source.AddrPort())
	case socks5.Address:
		if header, err := source.AppendTo(f.header[:3]); err == nil {
			f.header = header
		}
	}
}

// Read 读取当前目标的一份 UDP 报文。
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

// Write 封装一份 UDP 报文并回送给 SOCKS5 客户端。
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

// Close 结束当前目标的流并停止读取计时器。
func (f *udpFlow) Close() error {
	f.cancel()
	f.readTimer.Stop()
	return nil
}

// LocalAddr 返回 SOCKS5 UDP 中继的本地地址。
func (f *udpFlow) LocalAddr() net.Addr { return f.relay.LocalAddr() }

// RemoteAddr 返回客户端的 UDP 地址。
func (f *udpFlow) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(f.client) }

// SetDeadline 同时设置当前流的读写截止时间。
func (f *udpFlow) SetDeadline(t time.Time) error {
	_ = f.SetReadDeadline(t)
	return f.SetWriteDeadline(t)
}

// SetReadDeadline 设置当前流的读取截止时间，零值清除该限制。
func (f *udpFlow) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		f.readTimer.Stop()
	} else {
		f.readTimer.Reset(time.Until(t))
	}
	return nil
}

// SetWriteDeadline 设置当前流的写入截止时间，零值清除该限制。
func (f *udpFlow) SetWriteDeadline(t time.Time) error {
	f.mu.Lock()
	f.writeDeadline = t
	f.mu.Unlock()
	return nil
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
