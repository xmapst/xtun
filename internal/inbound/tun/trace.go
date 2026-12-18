package tun

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const maxPacketSize = header.IPv6MinimumSize + 65535

// Packet 是不带链路层头部的原始 IPv4 或 IPv6 报文。
type Packet []byte

type packetHeader struct {
	src, dst netip.Addr
	proto    uint8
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
		return packetHeader{ip.SourceAddress(), ip.DestinationAddress(), p[9]}, true
	case 6:
		if len(p) < header.IPv6MinimumSize {
			return packetHeader{}, false
		}
		ip := header.IPv6(p)
		return packetHeader{ip.SourceAddress(), ip.DestinationAddress(), p[6]}, true
	}
	return packetHeader{}, false
}
