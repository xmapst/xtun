package control

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"sync"

	"github.com/cilium/ebpf/perf"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/trace"
)

// tcEvent 的字段顺序和大小须与 redirect.c 中的 trace_event 一致。端口使用主机字节序。
type tcEvent struct {
	Index, Mark, Length, TUN                 uint32
	Source, Destination                      [16]byte
	SourcePort, DestinationPort              uint16
	Family, Protocol, Ingress, Reason, Flags uint8
	_                                        [3]byte
}

func (e *tcEvent) address(ip [16]byte, port uint16) netip.AddrPort {
	addr := netip.AddrFrom16(ip)
	if e.Family == 4 {
		addr = netip.AddrFrom4([4]byte(ip[:4]))
	}
	return netip.AddrPortFrom(addr, port)
}

func (e *tcEvent) log() {
	reasons := [...]string{"redirect", "local", "direct", "marked", "from_tun", "other"}
	if int(e.Reason) >= len(reasons) {
		return
	}
	network := "ip"
	switch e.Protocol {
	case unix.IPPROTO_TCP:
		network = "tcp"
	case unix.IPPROTO_UDP:
		network = "udp"
	}
	flow := trace.Flow{Protocol: e.Protocol, Source: e.address(e.Source, e.SourcePort), Destination: e.address(e.Destination, e.DestinationPort)}
	slog.Debug("tc packet classified", flow.Attr(),
		slog.Int("interface_index", int(e.Index)), slog.Bool("ingress", e.Ingress != 0),
		slog.String("decision", reasons[e.Reason]), slog.Int("tun_index", int(e.TUN)),
		slog.Uint64("mark", uint64(e.Mark)), slog.String("network", network),
		slog.Int("ip_protocol", int(e.Protocol)), slog.String("source", flow.Source.String()),
		slog.String("destination", flow.Destination.String()),
		slog.Int("tcp_flags", int(e.Flags)), slog.Int("bytes", int(e.Length)))
}

func (m *BPFManager) startTrace(ctx context.Context) func() {
	if !slog.Default().Enabled(ctx, slog.LevelDebug) {
		return func() {}
	}
	reader, err := perf.NewReader(m.objects.TraceEvents, 16*os.Getpagesize())
	if err != nil {
		slog.Warn("tc trace unavailable", slog.String("error", err.Error()))
		return func() {}
	}
	m.trace = 1
	var wg sync.WaitGroup
	wg.Go(func() {
		var record perf.Record
		for {
			if err := reader.ReadInto(&record); err != nil {
				if !errors.Is(err, perf.ErrClosed) {
					slog.Warn("tc trace stopped", slog.String("error", err.Error()))
				}
				return
			}
			if record.LostSamples != 0 {
				slog.Warn("tc trace events lost", slog.Uint64("lost_events", record.LostSamples))
				continue
			}
			var event tcEvent
			if _, err := binary.Decode(record.RawSample, binary.NativeEndian, &event); err != nil {
				slog.Warn("tc trace decode failed", slog.String("error", err.Error()))
				continue
			}
			event.log()
		}
	})
	slog.Info("tc trace started", slog.Bool("all_packets", true))
	return func() { _ = reader.Close(); wg.Wait() }
}
