package tun

import (
	"net/netip"

	"github.com/xmapst/xtun/internal/network/mipstack"
)

const maxPacketSize = 40 + 65535 // IPv6 固定首部加最大有效载荷。

// Packet 是不带链路层头部的原始 IPv4 或 IPv6 报文。
type Packet []byte

type packetHeader struct {
	src, dst netip.Addr
	proto    uint8
}

func (p Packet) header() (packetHeader, bool) {
	ip, err := mipstack.ParseIPPacket(p)
	if err != nil {
		return packetHeader{}, false
	}
	return packetHeader{ip.Source, ip.Destination, uint8(ip.Protocol)}, true
}
