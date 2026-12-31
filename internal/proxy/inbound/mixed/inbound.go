// Package mixed 在同一 TCP 端口接收 HTTP、SOCKS4、SOCKS4a 和 SOCKS5 请求。
package mixed

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pires/go-proxyproto"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/telemetry/trace"
)

var _ inbound.Inbound = (*Inbound)(nil)

var sockets = dialer.New(dialer.Config{TCPFastOpen: true})

// Inbound 识别可选的 PROXY 头并完成客户端协议握手。
type Inbound struct {
	listener    net.Listener
	proxyPolicy proxyproto.ConnPolicyFunc
}

// Close 停止接受新连接，允许重复调用。
func (m *Inbound) Close() error {
	err := m.listener.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Address 返回 Mixed 的实际监听地址。
func (m *Inbound) Address() string { return m.listener.Addr().String() }

// Run 并发处理连接，退出时取消并等待所有客户端会话。
func (m *Inbound) Run(parent context.Context, h inbound.Handler) error {
	slog.Info("mixed listener started", slog.String("address", m.listener.Addr().String()))
	ctx, cancel := context.WithCancel(parent)
	var clients sync.WaitGroup
	defer clients.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = m.Close() })
	defer stop()
	for {
		c, err := m.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		clients.Go(func() {
			defer c.Close()
			release := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer release()
			var meta inbound.Metadata
			meta.StartTrace()
			meta.Entry = "mixed"
			start := time.Now()
			src, _ := netip.ParseAddrPort(c.RemoteAddr().String())
			meta.Peer = src
			dst, _ := netip.ParseAddrPort(c.LocalAddr().String())
			meta.InboundPort = dst.Port()
			flow := trace.Flow{Protocol: 6, Source: src, Destination: dst}
			slog.Debug("mixed connection accepted", flow.Attr(), slog.Uint64("trace_id", meta.TraceID), slog.String("source", c.RemoteAddr().String()))
			if err := m.handle(ctx, h, c, meta); err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) {
				slog.Warn("mixed session failed", slog.Uint64("trace_id", meta.TraceID), slog.String("source", c.RemoteAddr().String()), slog.String("error", err.Error()))
			}
			slog.Debug("mixed session closed", slog.Uint64("trace_id", meta.TraceID), slog.Duration("elapsed", time.Since(start)))
		})
	}
}

type handshake struct {
	client    net.Conn
	reader    *bufio.Reader
	readBytes int64
	session   inbound.ConnSession
	udpClient netip.AddrPort
}

// Read 读取握手数据并记录从客户端接收的字节数。
func (h *handshake) Read(p []byte) (int, error) {
	n, err := h.client.Read(p)
	h.readBytes += int64(n)
	return n, err
}

func (h *handshake) readPosition() int64 {
	return h.readBytes - int64(h.reader.Buffered())
}

func (m *Inbound) handle(ctx context.Context, h inbound.Handler, c net.Conn, meta inbound.Metadata) error {
	start := time.Now()
	if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	hs := handshake{client: c}
	hs.reader = bufio.NewReader(&hs)
	hs.session.Metadata = meta
	hs.session.Conn = c
	hs.session.Reader = hs.reader
	if addr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		source := addr.AddrPort()
		hs.session.Source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	}
	if err := hs.readProxyHeader(m.proxyPolicy); err != nil {
		return err
	}
	first, err := hs.reader.Peek(1)
	if err != nil {
		return err
	}
	switch first[0] {
	case 4:
		err = hs.socks4()
	case 5:
		err = hs.socks5()
	default:
		if first[0] < 'A' || first[0] > 'Z' {
			return fmt.Errorf("未知代理协议")
		}
		err = hs.http()
	}
	if err != nil {
		return err
	}
	if err = c.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if hs.udpClient.IsValid() {
		return hs.serveUDP(ctx, h)
	}
	slog.Debug("mixed handshake parsed", slog.Uint64("trace_id", meta.TraceID),
		slog.String("protocol", hs.session.Protocol), slog.String("destination", hs.session.Destination),
		slog.Int("buffered_bytes", hs.reader.Buffered()), slog.Duration("elapsed", time.Since(start)))
	return h.HandleConn(ctx, hs.session)
}

// New 监听 addr。未指定 trustedProxies 时，仅信任回环地址发送的 PROXY 头。
func New(addr string, trustedProxies ...string) (*Inbound, error) {
	if len(trustedProxies) == 0 {
		trustedProxies = []string{"127.0.0.0/8", "::1"}
	}
	policy, err := proxyproto.PolicyFromRanges(trustedProxies, proxyproto.USE, proxyproto.REJECT)
	if err != nil {
		return nil, err
	}
	return Listen(addr, policy)
}

// Listen 监听 addr，使用提供的策略校验前置代理。
func Listen(addr string, policy proxyproto.ConnPolicyFunc) (*Inbound, error) {
	ln, err := sockets.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Inbound{listener: ln, proxyPolicy: policy}, nil
}
