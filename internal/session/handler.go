// Package session 负责入站会话的生命周期和双向转发。
package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/trace"
)

// Handler 由 Mixed 与 TUN 共用，每个会话使用同一个出站拨号器。
type Handler struct {
	dialer        outbound.Dialer
	monitor       *monitor.Manager
	policyID      string
	configVersion string
}

var _ inbound.Handler = (*Handler)(nil)

// New 创建会话处理器。manager 为 nil 时跳过会话登记和流量统计。
func New(dialer outbound.Dialer, manager *monitor.Manager, policyID, configVersion string) *Handler {
	if policyID == "" {
		policyID = "default"
	}
	if configVersion == "" {
		configVersion = "unknown"
	}
	return &Handler{dialer: dialer, monitor: manager, policyID: policyID, configVersion: configVersion}
}

func (h *Handler) auditEvent(meta inbound.Metadata, network, finalIP, result, reason string, tracked *monitor.Session, started time.Time) {
	if h.localDestination(meta.Destination, finalIP) {
		return
	}
	if meta.Entry == "" {
		meta.Entry = meta.Protocol
	}
	protocol := meta.Protocol
	if protocol == "tun" || protocol == "" {
		protocol = network
	}
	host := meta.Destination
	if parsed, _, err := net.SplitHostPort(meta.Destination); err == nil {
		host = parsed
	}
	targetDomain := ""
	if net.ParseIP(strings.Trim(host, "[]")) == nil {
		targetDomain = host
	}
	var upload, download int64
	if tracked != nil {
		traffic := tracked.Stats()
		upload, download = traffic.OutboundTX, traffic.OutboundRX
	}
	slog.Info("audit event",
		slog.String("event", "session"), slog.Time("timestamp", time.Now().UTC()),
		slog.Uint64("session_id", meta.TraceID), slog.String("client_address", meta.Source.String()),
		slog.String("proxy_address", meta.Peer.String()), slog.String("entry", meta.Entry),
		slog.String("target_domain", targetDomain), slog.String("final_ip", finalIP),
		slog.String("protocol", protocol), slog.String("policy_id", h.policyID),
		slog.String("result", result), slog.String("reason", reason),
		slog.Int64("bytes", upload+download), slog.Int64("upload_bytes", upload),
		slog.Int64("download_bytes", download), slog.Int64("duration_ms", time.Since(started).Milliseconds()),
		slog.String("config_version", h.configVersion))
}

// localDestination reports whether the requested host or connected address is
// assigned to one of this machine's interfaces. Local service access is kept
// out of the security audit stream because it never leaves the host.
func (h *Handler) localDestination(destination, finalIP string) bool {
	host := destination
	if parsed, _, err := net.SplitHostPort(destination); err == nil {
		host = parsed
	}
	host = strings.Trim(host, "[]")
	for _, candidate := range []string{host, strings.Trim(finalIP, "[]")} {
		ip := net.ParseIP(candidate)
		if ip == nil {
			continue
		}
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return false
		}
		for _, addr := range addrs {
			var localIP net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				localIP = value.IP
			case *net.IPAddr:
				localIP = value.IP
			}
			if localIP != nil && localIP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func (h *Handler) finalIP(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	address := conn.RemoteAddr().String()
	if host, _, err := net.SplitHostPort(address); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(address, "[]")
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
	started := time.Now()
	var tracked *monitor.Session
	if h.monitor != nil {
		if s.TraceID == 0 {
			s.StartTrace()
		}
		ctx, tracked = h.monitor.Track(ctx, "tcp", s.Metadata)
		tracked.Receive(s.RequestBytes)
	}
	allowed, reason, remoteIP := false, "", ""
	defer func() {
		h.auditEvent(s.Metadata, "tcp", remoteIP, map[bool]string{true: "allowed", false: "denied"}[allowed], reason, tracked, started)
		if tracked != nil {
			tracked.Finish()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = s.Conn.Close() })
	defer stop()
	up, err := h.dial(ctx, "tcp", s.Metadata)
	if err == nil {
		allowed = true
		remoteIP = h.finalIP(up)
		if tracked != nil {
			tracked.SetRemote(up.RemoteAddr())
			up = tracked.CountOutbound(up)
		}
		defer up.Close()
	}
	if ctx.Err() != nil {
		reason = "cancelled"
		return nil
	}
	if s.Reply != nil {
		replyErr := s.Reply(err)
		slog.Debug("mixed handshake reply", slog.Uint64("trace_id", s.TraceID), slog.Bool("accepted", err == nil), slog.Bool("write_ok", replyErr == nil))
		err = errors.Join(err, replyErr)
	}
	if err != nil {
		reason = err.Error()
		return err
	}
	stopUp := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopUp()
	client := s.Conn
	if tracked != nil {
		client = tracked.CountInbound(client)
	}
	if s.Exchange != nil {
		var received func(int64)
		if tracked != nil {
			received = tracked.Receive
		}
		err = s.Exchange(ctx, up, client, received)
	} else {
		reader := s.Reader
		if reader == nil {
			reader = client
		} else if tracked != nil {
			reader = tracked.CountInboundReader(reader)
		}
		err = h.relay(s.TraceID, client, reader, up)
	}
	if ctx.Err() != nil {
		reason = "cancelled"
		return nil
	}
	if err == nil {
		reason = "completed"
	} else {
		reason = err.Error()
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
	started := time.Now()
	var tracked *monitor.Session
	if h.monitor != nil {
		if s.TraceID == 0 {
			s.StartTrace()
		}
		ctx, tracked = h.monitor.Track(ctx, "udp", s.Metadata)
	}
	allowed, reason, remoteIP := false, "", ""
	defer func() {
		h.auditEvent(s.Metadata, "udp", remoteIP, map[bool]string{true: "allowed", false: "denied"}[allowed], reason, tracked, started)
		if tracked != nil {
			tracked.Finish()
		}
	}()
	up, err := h.dial(ctx, "udp", s.Metadata)
	if err != nil {
		if ctx.Err() != nil {
			reason = "cancelled"
			return nil
		}
		reason = err.Error()
		return err
	}
	allowed = true
	remoteIP = h.finalIP(up)
	if s.OnDial != nil {
		s.OnDial(up.RemoteAddr())
	}
	if tracked != nil {
		tracked.SetRemote(up.RemoteAddr())
		up = tracked.CountOutbound(up)
		s.Conn = tracked.CountInbound(s.Conn)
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
		reason = "timeout"
		return nil
	}
	if err == nil {
		reason = "completed"
	} else {
		reason = err.Error()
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
