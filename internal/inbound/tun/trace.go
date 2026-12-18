package tun

import (
	"encoding/binary"
	"log/slog"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/xmapst/xtun/internal/trace"
)

const maxPacketSize = header.IPv6MinimumSize + 65535

// Packet 是不带链路层头部的原始 IPv4 或 IPv6 报文。
type Packet []byte

type packetHeader struct {
	src, dst netip.Addr
	proto    uint8
	offset   int
}

func (p Packet) header() (packetHeader, bool) {
	if len(p) == 0 {
		return packetHeader{}, false
	}
	switch p[0] >> 4 {
	case 4:
		ip := header.IPv4(p)
		if !ip.IsValid(len(p)) {
			return packetHeader{}, false
		}
		offset := int(ip.HeaderLength())
		if ip.FragmentOffset() != 0 {
			// 非首片没有传输层头部。
			offset = len(p)
		}
		return packetHeader{ip.SourceAddress(), ip.DestinationAddress(), p[9], offset}, true
	case 6:
		if len(p) < header.IPv6MinimumSize {
			return packetHeader{}, false
		}
		ip := header.IPv6(p)
		return packetHeader{ip.SourceAddress(), ip.DestinationAddress(), p[6], header.IPv6MinimumSize}, true
	}
	return packetHeader{}, false
}

// ParsePorts 从指定传输层偏移读取 TCP 或 UDP 的源端口和目标端口。
func (p Packet) ParsePorts(proto uint8, offset int) (src, dst uint16, ok bool) {
	if (proto != byte(tcp.ProtocolNumber) && proto != byte(udp.ProtocolNumber)) || offset < 0 || offset > len(p)-4 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(p[offset:]), binary.BigEndian.Uint16(p[offset+2:]), true
}

func (p Packet) trace(direction string, count uint64) {
	ip, ok := p.header()
	if !ok {
		return
	}
	sport, dport, _ := p.ParsePorts(ip.proto, ip.offset)
	var flags byte
	if ip.proto == byte(tcp.ProtocolNumber) && len(p) >= ip.offset+14 {
		flags = p[ip.offset+13]
	}
	flow := trace.Flow{Protocol: ip.proto, Source: netip.AddrPortFrom(ip.src, sport), Destination: netip.AddrPortFrom(ip.dst, dport)}
	slog.Debug("tun packet", flow.Attr(), slog.String("direction", direction), slog.Uint64("packet_count", count),
		slog.String("source", flow.Source.String()), slog.String("destination", flow.Destination.String()),
		slog.Int("ip_protocol", int(ip.proto)), slog.Int("tcp_flags", int(flags)), slog.Int("bytes", len(p)))
}
