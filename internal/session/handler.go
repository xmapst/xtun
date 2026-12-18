// Package session 负责入站会话的生命周期和双向转发。
package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/trace"
)

// Handler 由 Mixed 与 TUN 共用，每个会话使用同一个出站拨号器。
type Handler struct {
	dialer  outbound.Dialer
	monitor *monitor.Manager
}

var _ inbound.Handler = (*Handler)(nil)

// New 创建会话处理器。manager 为 nil 时跳过会话登记和流量统计。
func New(dialer outbound.Dialer, manager *monitor.Manager) *Handler {
	return &Handler{dialer: dialer, monitor: manager}
}

func (h *Handler) dial(ctx context.Context, network string, m inbound.Metadata) (net.Conn, error) {
	slog.Debug("direct dial started", slog.Uint64("trace_id", m.TraceID),
		slog.String("protocol", m.Protocol), slog.String("network", network),
		slog.String("source", m.Source.String()), slog.String("destination", m.Destination))
	start := time.Now()
	conn, err := h.dialer.DialContext(ctx, network, m.Destination)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		slog.Warn("direct dial failed", slog.Uint64("trace_id", m.TraceID), slog.String("network", network), slog.String("source", m.Source.String()),
			slog.String("destination", m.Destination), slog.Duration("elapsed", time.Since(start)), slog.String("error", err.Error()))
		return nil, err
	}
	local, _ := netip.ParseAddrPort(conn.LocalAddr().String())
	remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	flow := trace.Flow{Protocol: 6, Source: local, Destination: remote}
	if network == "udp" {
		flow.Protocol = 17
	}
	slog.Debug("direct dial connected", flow.Attr(), slog.Uint64("trace_id", m.TraceID), slog.String("network", network), slog.String("source", m.Source.String()),
		slog.String("destination", m.Destination), slog.String("local_address", conn.LocalAddr().String()),
		slog.String("remote_address", conn.RemoteAddr().String()), slog.Duration("elapsed", time.Since(start)))
	return conn, nil
}

// HandleConn 建立 TCP 出站连接，按拨号结果应答握手并转发数据。
func (h *Handler) HandleConn(ctx context.Context, s inbound.ConnSession) error {
	var tracked *monitor.Session
	if h.monitor != nil {
		if s.TraceID == 0 {
			s.StartTrace()
		}
		ctx, tracked = h.monitor.Track(ctx, "tcp", s.Metadata)
		defer tracked.Finish()
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Conn.Close() })
	defer stop()
	if s.Reader == nil {
		s.Reader = s.Conn
	}
	up, err := h.dial(ctx, "tcp", s.Metadata)
	if err == nil {
		if tracked != nil {
			up = tracked.Count(up)
		}
		defer up.Close()
	}
	if ctx.Err() != nil {
		return nil
	}
	if s.Reply != nil {
		replyErr := s.Reply(err)
		slog.Debug("mixed handshake reply", slog.Uint64("trace_id", s.TraceID), slog.Bool("accepted", err == nil), slog.Bool("write_ok", replyErr == nil))
		err = errors.Join(err, replyErr)
	}
	if err != nil {
		return err
	}
	stopUp := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopUp()
	if s.Exchange != nil {
		err = s.Exchange(ctx, up)
	} else {
		err = h.relay(s.TraceID, s.Conn, s.Reader, up)
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (h *Handler) relay(traceID uint64, client net.Conn, reader io.Reader, up net.Conn) error {
	done := make(chan error, 2)
	copyTo := func(direction string, dst net.Conn, src io.Reader) {
		start := time.Now()
		n, err := io.Copy(dst, src)
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				err = dst.Close()
			}
		}
		reason := "eof"
		if err != nil {
			reason = err.Error()
		}
		slog.Debug("tcp relay finished", slog.Uint64("trace_id", traceID), slog.String("direction", direction), slog.Int64("bytes", n), slog.Duration("elapsed", time.Since(start)), slog.String("reason", reason))
		done <- err
	}
	go copyTo("upload", up, reader)
	go copyTo("download", client, up)
	first := <-done
	if first != nil {
		_ = client.Close()
		_ = up.Close()
	}
	return errors.Join(first, <-done)
}

// HandlePacket 按报文双向转发 UDP 数据，空闲超时或任一方向出错时结束会话。
func (h *Handler) HandlePacket(ctx context.Context, s inbound.PacketSession) error {
	var tracked *monitor.Session
	if h.monitor != nil {
		if s.TraceID == 0 {
			s.StartTrace()
		}
		ctx, tracked = h.monitor.Track(ctx, "udp", s.Metadata)
		defer tracked.Finish()
	}
	up, err := h.dial(ctx, "udp", s.Metadata)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if tracked != nil {
		up = tracked.Count(up)
	}
	defer up.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = up.Close()
		_ = s.Conn.Close()
	})
	defer stop()
	done := make(chan error, 2)
	go h.copyPackets(s.TraceID, "download", s.Conn, up, done)
	go h.copyPackets(s.TraceID, "upload", up, s.Conn, done)
	err = <-done
	_ = up.Close()
	_ = s.Conn.Close()
	<-done
	var timeout net.Error
	if ctx.Err() != nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		return nil
	}
	return err
}

func (h *Handler) copyPackets(traceID uint64, direction string, dst, src net.Conn, done chan<- error) {
	var packets, total int64
	buf := make([]byte, 65535)
	for {
		deadline := time.Now().Add(2 * time.Minute)
		_ = src.SetDeadline(deadline)
		_ = dst.SetDeadline(deadline)
		n, err := src.Read(buf)
		if err == nil {
			var written int
			written, err = dst.Write(buf[:n])
			if err == nil && written != n {
				err = io.ErrShortWrite
			}
		}
		if err != nil {
			slog.Debug("udp relay finished", slog.Uint64("trace_id", traceID), slog.String("direction", direction), slog.Int64("bytes", total), slog.Int64("packets", packets), slog.String("reason", err.Error()))
			done <- err
			return
		}
		packets++
		total += int64(n)
		if packets == 1 {
			slog.Debug("udp first packet relayed", slog.Uint64("trace_id", traceID), slog.String("direction", direction), slog.Int("bytes", n))
		}
	}
}
