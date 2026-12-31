package session

import (
	"context"
	"net"
	"time"

	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/router"
	"github.com/xmapst/xtun/internal/telemetry/monitor"
)

func (h *Handler) serveDNS(ctx context.Context, network string, meta inbound.Metadata, conn net.Conn, selected router.Decision, started time.Time) error {
	var tracked *monitor.Session
	var wrap func(net.Conn) net.Conn
	if h.monitor != nil {
		ctx, tracked = h.monitor.Track(ctx, network, meta, selected.Info, selected.RuleID, selected.Revision)
		defer tracked.Finish()
		conn = tracked.CountInbound(conn)
		wrap = tracked.CountOutbound
	}
	err := selected.DNS.Serve(ctx, network, meta.Source.Addr(), conn, wrap)
	result, reason := "allowed", "completed"
	if err != nil {
		result, reason = "denied", err.Error()
	}
	h.auditEvent(meta, network, "", result, reason, selected, tracked, started)
	return err
}
