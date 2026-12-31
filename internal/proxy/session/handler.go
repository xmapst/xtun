// Package session 负责入站会话的生命周期和双向转发。
package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/router"
	"github.com/xmapst/xtun/internal/telemetry/monitor"
	"github.com/xmapst/xtun/internal/telemetry/trace"
)

// Router 为新会话提供同一版本的路由和识别配置。
type Router interface {
	BypassMark() uint32
	SessionRoutes() router.SessionRoutes
}

// Handler 由 Mixed 与 TUN 共用，按会话选择出站并转发数据。
type Handler struct {
	echo    echoHandler
	router  Router
	monitor *monitor.Manager
}

var _ inbound.Handler = (*Handler)(nil)

func (h *Handler) logRoute(ctx context.Context, network string, meta *inbound.Metadata, selected router.Decision) {
	if meta.TraceID == 0 {
		meta.StartTrace()
	}
	if h.monitor != nil && !h.monitor.Logs.AllowRoute() {
		return
	}
	attrs := []slog.Attr{
		slog.String("source", meta.SourceText()), slog.String("destination", meta.Destination),
		slog.String("rule_id", selected.RuleID), slog.String("outbound_name", selected.Info.Name),
		slog.String("outbound", selected.Info.Type), slog.Uint64("route_revision", selected.Revision),
		slog.Uint64("trace_id", meta.TraceID), slog.String("entry", meta.Entry),
		slog.String("network", network), slog.String("protocol", meta.Protocol),
	}
	if meta.Proxied {
		attrs = append(attrs, slog.String("proxy_peer", meta.Peer.String()))
	}
	if meta.Domain != "" {
		attrs = append(attrs, slog.String("target_domain", meta.Domain), slog.String("sniffed_protocol", meta.SniffedProtocol))
	}
	if selected.Info.Address != "" {
		attrs = append(attrs, slog.String("upstream", selected.Info.Address))
	}
	if selected.Info.Interface != "" {
		attrs = append(attrs, slog.String("outbound_interface", selected.Info.Interface))
	}
	slog.LogAttrs(ctx, slog.LevelInfo, "route selected", attrs...)
}

func (h *Handler) auditEvent(meta inbound.Metadata, network, finalIP, result, reason string, selected router.Decision, tracked *monitor.Session, started time.Time) {
	if h.monitor != nil && !h.monitor.Logs.AllowAudit(result == "allowed") {
		return
	}
	egress := selected.Info
	if egress.Type == outbound.DirectType && h.localDestination(meta.Destination, finalIP) {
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
	targetDomain := meta.Domain
	if targetDomain == "" && net.ParseIP(strings.Trim(host, "[]")) == nil {
		targetDomain = host
	}
	var upload, download int64
	if tracked != nil {
		traffic := tracked.Stats()
		upload, download = traffic.OutboundTX, traffic.OutboundRX
	}
	slog.Info("audit event",
		slog.String("event", "session"), slog.Time("timestamp", time.Now().UTC()),
		slog.Uint64("session_id", meta.TraceID), slog.String("client_address", meta.SourceText()),
		slog.String("proxy_address", meta.Peer.String()), slog.String("entry", meta.Entry),
		slog.String("target_domain", targetDomain), slog.String("sniffed_protocol", meta.SniffedProtocol), slog.String("final_ip", finalIP),
		slog.String("outbound", egress.Type), slog.String("outbound_name", egress.Name), slog.String("upstream", egress.Address),
		slog.String("outbound_interface", egress.Interface), slog.String("outbound_pool", egress.Pool),
		slog.String("protocol", protocol), slog.String("policy_id", selected.RuleID),
		slog.String("result", result), slog.String("reason", reason),
		slog.Int64("bytes", upload+download), slog.Int64("upload_bytes", upload),
		slog.Int64("download_bytes", download), slog.Int64("duration_ms", time.Since(started).Milliseconds()),
		slog.String("config_version", strconv.FormatUint(selected.Revision, 10)))
}

// localDestination 检查请求目标或连接地址是否属于本机网卡，用于识别本机服务访问。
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

func (h *Handler) finalIP(target net.Addr) string {
	if target == nil {
		return ""
	}
	address := target.String()
	if host, _, err := net.SplitHostPort(address); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(address, "[]")
}

func (h *Handler) dial(ctx context.Context, network string, m inbound.Metadata, selected *router.Decision) (outbound.Connection, error) {
	egress := selected.Info
	route := slog.Group("route", slog.String("outbound", egress.Name), slog.String("rule_id", selected.RuleID), slog.Uint64("revision", selected.Revision))
	slog.Debug("outbound dial started", slog.Uint64("trace_id", m.TraceID), slog.String("outbound", egress.Type),
		route, slog.String("protocol", m.Protocol), slog.String("network", network),
		slog.String("source", m.Source.String()), slog.String("destination", m.Destination))
	start := time.Now()
	if selected.Resolver != nil && m.Source.IsValid() {
		// 直连 IP 不触发域名解析。出站池和代理还可能解析代理服务器或 UDP 中继的域名。
		if _, err := netip.ParseAddrPort(m.Destination); egress.Type != outbound.DirectType || err != nil {
			ctx = dialer.WithSessionResolver(ctx, selected.Resolver.ResolverFor(m.Source.Addr()))
		}
	}
	result, err := selected.Outbound.DialContext(ctx, network, m.Destination)
	if err != nil {
		if ctx.Err() != nil {
			return outbound.Connection{}, ctx.Err()
		}
		slog.Warn("outbound dial failed", slog.Uint64("trace_id", m.TraceID), slog.String("outbound", egress.Type), route, slog.String("network", network), slog.String("source", m.Source.String()),
			slog.String("outbound_interface", egress.Interface), slog.String("destination", m.Destination), slog.Duration("elapsed", time.Since(start)), slog.String("error", err.Error()))
		return outbound.Connection{}, err
	}
	if result.Member != nil {
		selected.Info = *result.Member
		egress = selected.Info
	}
	conn := result.Conn
	local, _ := netip.ParseAddrPort(conn.LocalAddr().String())
	remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	flow := trace.Flow{Protocol: 6, Source: local, Destination: remote}
	if network == "udp" {
		flow.Protocol = 17
	}
	slog.Debug("outbound dial connected", flow.Attr(), slog.Uint64("trace_id", m.TraceID), slog.String("outbound", egress.Type), route, slog.String("network", network), slog.String("source", m.Source.String()),
		slog.String("outbound_name", egress.Name), slog.String("outbound_interface", egress.Interface),
		slog.String("destination", m.Destination), slog.String("local_address", conn.LocalAddr().String()),
		slog.String("remote_address", conn.RemoteAddr().String()), slog.Duration("elapsed", time.Since(start)))
	return result, nil
}

// HandleConn 建立 TCP 出站连接，按拨号结果应答握手并转发数据。
func (h *Handler) HandleConn(ctx context.Context, s inbound.ConnSession) error {
	started := time.Now()
	routes := h.router.SessionRoutes()
	selected, inspect := routes.Plan("tcp", s.Metadata)
	if inspect && s.Reader == nil {
		host, protocol, replay := sniffTCP(ctx, s.Conn, routes.Sniffer.TimeoutMS)
		s.Reader = replay
		selected = routes.WithDomain("tcp", &s.Metadata, selected, host, protocol)
	}
	h.logRoute(ctx, "tcp", &s.Metadata, selected)
	if selected.DNS != nil {
		return h.serveDNS(ctx, "tcp", s.Metadata, s.Conn, selected, started)
	}
	var tracked *monitor.Session
	if h.monitor != nil {
		ctx, tracked = h.monitor.Track(ctx, "tcp", s.Metadata, selected.Info, selected.RuleID, selected.Revision)
		tracked.Receive(s.RequestBytes)
	}
	allowed, reason, remoteIP := false, "", ""
	defer func() {
		h.auditEvent(s.Metadata, "tcp", remoteIP, map[bool]string{true: "allowed", false: "denied"}[allowed], reason, selected, tracked, started)
		if tracked != nil {
			tracked.Finish()
		}
	}()
	if selected.Info.Type == outbound.RejectType {
		reason = outbound.ErrRejected.Error()
		if s.Reply != nil {
			return s.Reply(outbound.ErrRejected)
		}
		if conn, ok := s.Conn.(interface{ SetLinger(int) error }); ok {
			return conn.SetLinger(0)
		}
		return nil
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Conn.Close() })
	defer stop()
	connection, err := h.dial(ctx, "tcp", s.Metadata, &selected)
	if err != nil && tracked != nil && ctx.Err() == nil {
		tracked.DialFailed(err)
	}
	up := connection.Conn
	if err == nil {
		allowed = true
		remoteIP = h.finalIP(connection.Target)
		if tracked != nil {
			tracked.SetRemote(connection.Target, up.LocalAddr(), up.RemoteAddr(), connection.Member)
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
	forward, err := h.PreparePacket(ctx, s.Metadata, nil)
	if forward == nil {
		return err
	}
	return forward(s)
}

// PreparePacket 普通 UDP 仍在创建端点前选路和拒绝。QUIC 需要等端点接收后续
// 分片，在会话协程中完成识别，不能阻塞协议栈的首包回调。
func (h *Handler) PreparePacket(ctx context.Context, meta inbound.Metadata, req inbound.PacketRequest) (func(inbound.PacketSession) error, error) {
	started := time.Now()
	routes := h.router.SessionRoutes()
	selected, inspect := routes.Plan("udp", meta)
	if inspect && (req == nil || quicInitial(req.Payload())) {
		var reject func() error
		if req != nil {
			reject = req.PortUnreachableReply()
		}
		return func(s inbound.PacketSession) error {
			host, packets := sniffQUIC(ctx, s.Conn, routes.Sniffer.TimeoutMS)
			choice := routes.WithDomain("udp", &meta, selected, host, "quic")
			h.logRoute(ctx, "udp", &meta, choice)
			if choice.Info.Type == outbound.RejectType {
				h.rejectPacket(ctx, meta, choice, started)
				if reject != nil {
					return reject()
				}
				return nil
			}
			s.Metadata = meta
			return h.forwardPacket(ctx, s, choice, started, packets)
		}, nil
	}
	h.logRoute(ctx, "udp", &meta, selected)
	if selected.Info.Type == outbound.RejectType {
		h.rejectPacket(ctx, meta, selected, started)
		if req != nil {
			return nil, req.Reject()
		}
		return nil, nil
	}
	return func(s inbound.PacketSession) error {
		s.Metadata = meta
		return h.forwardPacket(ctx, s, selected, started, nil)
	}, nil
}

func (h *Handler) rejectPacket(ctx context.Context, meta inbound.Metadata, selected router.Decision, started time.Time) {
	var tracked *monitor.Session
	if h.monitor != nil {
		_, tracked = h.monitor.Track(ctx, "udp", meta, selected.Info, selected.RuleID, selected.Revision)
		defer tracked.Finish()
	}
	h.auditEvent(meta, "udp", "", "denied", outbound.ErrRejected.Error(), selected, tracked, started)
}

func (h *Handler) forwardPacket(ctx context.Context, s inbound.PacketSession, selected router.Decision, started time.Time, packets [][]byte) error {
	if selected.DNS != nil {
		return h.serveDNS(ctx, "udp", s.Metadata, s.Conn, selected, started)
	}
	var tracked *monitor.Session
	if h.monitor != nil {
		ctx, tracked = h.monitor.Track(ctx, "udp", s.Metadata, selected.Info, selected.RuleID, selected.Revision)
	}
	allowed, reason, remoteIP := false, "", ""
	defer func() {
		h.auditEvent(s.Metadata, "udp", remoteIP, map[bool]string{true: "allowed", false: "denied"}[allowed], reason, selected, tracked, started)
		if tracked != nil {
			tracked.Finish()
		}
	}()
	connection, err := h.dial(ctx, "udp", s.Metadata, &selected)
	if err != nil {
		if ctx.Err() != nil {
			reason = "cancelled"
			return nil
		}
		reason = err.Error()
		if selected.Info.Type == outbound.DirectType && h.udpDialError(ctx, s.Conn, err, selected.Info.Interface) {
			return nil
		}
		return err
	}
	up := connection.Conn
	allowed = true
	remoteIP = h.finalIP(connection.Target)
	onSource := s.OnSource
	if onSource != nil && connection.Target != nil {
		onSource(connection.Target)
		onSource = nil
	}
	path, err := h.udpPath(s.Conn, up)
	if err != nil {
		_ = up.Close()
		reason = err.Error()
		return err
	}
	upload := h.directUDPUpload(s.Conn, up, tracked, path)
	if tracked != nil {
		tracked.SetRemote(connection.Target, up.LocalAddr(), up.RemoteAddr(), connection.Member)
		up = tracked.CountOutbound(up)
		s.Conn = tracked.CountInbound(s.Conn)
	}
	// 先按原边界重放已消费的报文，后续流量继续使用批量读取和 UDP 分段。
	if len(packets) != 0 {
		if path != nil {
			err = path.initialHops()
		}
		if err == nil {
			err = replayDatagrams(up, packets, tracked)
		}
		if err != nil {
			if path != nil && path.reply(ctx, err, selected.Info.Interface) {
				reason = "ICMP"
				_ = up.Close()
				return nil
			}
			_ = up.Close()
			reason = err.Error()
			return err
		}
		packets = nil
	}
	if upload == nil {
		upload = singlePacket(up, s.Conn, nil)
	}
	done := make(chan error, 2)
	// 两个方向共用空闲计时器，避免每个报文都重设四个读写截止时间。
	idle := time.NewTimer(udpIdleTimeout)
	defer idle.Stop()
	go h.copyPackets(s.TraceID, "download", singlePacket(s.Conn, up, onSource), idle, done)
	go h.copyPackets(s.TraceID, "upload", upload, idle, done)
	remaining := 2
	select {
	case err = <-done:
		remaining--
		if path != nil && err != nil && ctx.Err() == nil && path.reply(ctx, err, selected.Info.Interface) {
			err = nil
		}
	case <-ctx.Done():
		err = ctx.Err()
	case <-idle.C:
		err = context.DeadlineExceeded
	}
	_ = up.Close()
	_ = s.Conn.Close()
	for range remaining {
		<-done
	}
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

func replayDatagrams(dst io.Writer, packets [][]byte, tracked *monitor.Session) error {
	for _, packet := range packets {
		if tracked != nil {
			tracked.Receive(int64(len(packet)))
		}
		n, err := dst.Write(packet)
		if err != nil {
			return err
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
	}
	return nil
}

const udpIdleTimeout = 2 * time.Minute

type packetTransfer func([]byte) (bytes, packets int, err error)

func singlePacket(dst, src net.Conn, onSource func(net.Addr)) packetTransfer {
	read := src.Read
	if reader, ok := src.(outbound.PacketReader); ok && onSource != nil {
		read = func(p []byte) (int, error) {
			n, source, err := reader.ReadPacket(p)
			if err == nil && source != nil {
				onSource(source)
			}
			return n, err
		}
	}
	return func(buf []byte) (int, int, error) {
		n, err := read(buf)
		if err != nil {
			return 0, 0, err
		}
		written, err := dst.Write(buf[:n])
		if err == nil && written != n {
			err = io.ErrShortWrite
		}
		return written, 1, err
	}
}

func (h *Handler) copyPackets(traceID uint64, direction string, transfer packetTransfer, idle *time.Timer, done chan<- error) {
	var packets, total int64
	buf := make([]byte, 65535)
	for {
		n, count, err := transfer(buf)
		if err != nil {
			slog.Debug("udp relay finished", slog.Uint64("trace_id", traceID), slog.String("direction", direction), slog.Int64("bytes", total), slog.Int64("packets", packets), slog.String("reason", err.Error()))
			done <- err
			return
		}
		idle.Reset(udpIdleTimeout)
		if packets == 0 {
			slog.Debug("udp first packet relayed", slog.Uint64("trace_id", traceID), slog.String("direction", direction), slog.Int("bytes", n/count))
		}
		packets += int64(count)
		total += int64(n)
	}
}

// New 创建会话处理器。manager 为 nil 时跳过会话登记和流量统计。
func New(routes Router, manager *monitor.Manager) *Handler {
	return &Handler{router: routes, monitor: manager, echo: newEchoHandler()}
}
