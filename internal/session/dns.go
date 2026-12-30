package session

import (
	"context"
	"net"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/router"
)

func (h *Handler) serveDNS(ctx context.Context, network string, meta inbound.Metadata, conn net.Conn, selected router.Decision, started time.Time) error {
	var tracked *monitor.Session
	var wrap func(net.Conn) net.Conn
	if h.monitor != nil {
		ctx, tracked = h.monitor.Track(ctx, network, meta, selected)
		defer tracked.Finish()
		conn = tracked.CountInbound(conn)
		wrap = tracked.CountOutbound
	}
	err := selected.DNS.Serve(ctx, network, conn, wrap)
	result, reason := "allowed", "completed"
	if err != nil {
		result, reason = "denied", err.Error()
	}
	h.auditEvent(meta, network, "", result, reason, selected, tracked, started)
	return err
}
