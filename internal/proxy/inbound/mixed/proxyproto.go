package mixed

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/pires/go-proxyproto"
)

// forwardedConn 提供可信前置代理声明的地址，并保留 TCP 半关闭能力。
type forwardedConn struct {
	*net.TCPConn
	source, destination *net.TCPAddr
}

// RemoteAddr 返回 PROXY 头声明的客户端地址。
func (c *forwardedConn) RemoteAddr() net.Addr { return c.source }

// LocalAddr 返回客户端连接前置代理时使用的目标地址。
func (c *forwardedConn) LocalAddr() net.Addr { return c.destination }

func (h *handshake) readProxyHeader(policy proxyproto.ConnPolicyFunc) error {
	// 与后续握手共享 reader 和截止时间，保留合并到达的应用数据。
	header, err := proxyproto.Read(h.reader)
	if errors.Is(err, proxyproto.ErrNoProxyProtocol) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("解析 PROXY 头失败 %w", err)
	}
	peer := h.client.RemoteAddr()
	action, err := policy(proxyproto.ConnPolicyOptions{Upstream: peer, Downstream: h.client.LocalAddr()})
	if err != nil {
		return err
	}
	if action != proxyproto.USE {
		return errors.New("不可信的 PROXY 头来源")
	}
	if header.Command == proxyproto.PROXY {
		src, dst, ok := header.TCPAddrs()
		if !ok {
			return errors.New("Mixed 仅支持 TCP PROXY 头")
		}
		addr := src.AddrPort()
		h.session.Source = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		h.session.Proxied = true
		if conn, ok := h.client.(*net.TCPConn); ok {
			h.session.Conn = &forwardedConn{conn, src, dst}
		}
	}
	slog.Debug("proxy header parsed", slog.Uint64("trace_id", h.session.TraceID), slog.Int("version", int(header.Version)),
		slog.String("peer", peer.String()), slog.String("source", h.session.Source.String()), slog.Bool("local", header.Command == proxyproto.LOCAL))
	return nil
}
