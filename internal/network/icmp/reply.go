package icmp

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/network/mipstack"
)

// Restore 还原 Echo 标识和序号，错误则使用客户端实际发送的原始 IP 报文。
// 外层源地址始终来自应答节点，保留中间路由器的地址和剩余跳数。
func (r Response) Restore(req mipstack.ICMPForwarderMessage, original []byte) ([]byte, error) {
	msg := r.Message
	if msg.IsEchoReply() {
		msg.Destination = req.Source
		copy(msg.Body[:4], req.Payload[4:8])
		return packet(msg, r.HopLimit)
	}
	e, err := msg.ICMPError()
	if err != nil {
		return nil, err
	}
	return ErrorPacket(e, req.Source, original, r.HopLimit)
}

func ErrorPacket(e mipstack.ICMPError, dst netip.Addr, original []byte, hops int) ([]byte, error) {
	limit := 548
	if dst.Is6() {
		limit = 1232
	}
	if len(e.Extensions) > 0 {
		limit -= 4 + len(e.Extensions)
		if limit < 128 {
			return nil, unix.EMSGSIZE
		}
		limit &= ^7
	}
	e.QuotedPacket = original[:min(len(original), limit)]
	msg, err := e.ICMPMessage(dst)
	if err != nil {
		return nil, err
	}
	return packet(msg, hops)
}

func packet(msg mipstack.ICMPMessage, hops int) ([]byte, error) {
	protocol := mipstack.ProtocolICMPv4
	if msg.Source.Is6() {
		protocol = mipstack.ProtocolICMPv6
	}
	payload, err := msg.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return (mipstack.IPPacket{Source: msg.Source, Destination: msg.Destination, Protocol: protocol, HopLimit: hops, Payload: payload}).MarshalBinary()
}

// LocalError 将网关自身的跳数耗尽、选路失败或本地链路 MTU 限制通知客户端。
func LocalError(src, dst netip.Addr, original []byte, cause error, mtu uint32, device string, mark uint32) ([]byte, error) {
	var e mipstack.ICMPError
	switch {
	case cause == nil:
		e.Type = mipstack.ICMPv4TypeTimeExceeded
		if src.Is6() {
			e.Type = mipstack.ICMPv6TypeTimeExceeded
		}
	case errors.Is(cause, unix.EMSGSIZE):
		if mtu == 0 {
			routes, err := netlink.RouteGetWithOptions(dst.AsSlice(), &netlink.RouteGetOptions{Oif: device, Mark: mark})
			if err != nil || len(routes) == 0 {
				return nil, cause
			}
			mtu = uint32(routes[0].MTU)
			if mtu == 0 {
				iface, err := net.InterfaceByIndex(routes[0].LinkIndex)
				if err != nil {
					return nil, err
				}
				mtu = uint32(iface.MTU)
			}
		}
		e.Type, e.Code, e.MTU = mipstack.ICMPv4TypeDestinationUnreachable, mipstack.ICMPv4DestinationUnreachableCodeFragmentationNeeded, mtu
		if src.Is6() {
			e.Type, e.Code = mipstack.ICMPv6TypePacketTooBig, 0
		}
	case errors.Is(cause, unix.ENETUNREACH), errors.Is(cause, unix.EHOSTUNREACH):
		e.Type = mipstack.ICMPv4TypeDestinationUnreachable
		if src.Is6() {
			e.Type = mipstack.ICMPv6TypeDestinationUnreachable
		}
		if errors.Is(cause, unix.EHOSTUNREACH) {
			e.Code = mipstack.ICMPv4DestinationUnreachableCodeHost
			if src.Is6() {
				e.Code = mipstack.ICMPv6DestinationUnreachableCodeAddress
			}
		}
	default:
		return nil, cause
	}
	routes, err := netlink.RouteGet(src.AsSlice())
	if err != nil {
		return nil, err
	}
	if len(routes) == 0 {
		return nil, unix.ENETUNREACH
	}
	reporter, ok := netip.AddrFromSlice(routes[0].Src)
	if !ok {
		return nil, unix.EADDRNOTAVAIL
	}
	e.Reporter = reporter.Unmap()
	return ErrorPacket(e, src, original, 64)
}

// SendLocal 让内核直接从本机发出网关生成的错误。将网关自己的地址作为
// TUN 入站源地址会被 Linux 的 accept_local 校验丢弃。
func (c *Client) SendLocal(ctx context.Context, mark uint32, packet []byte) error {
	ip, err := mipstack.ParseIPPacket(packet)
	if err != nil {
		return err
	}
	s, err := c.open(ctx, mark, ip.Destination.Is6(), false)
	if err != nil {
		return err
	}
	_, err = s.conn.WriteToIP(ip.Payload, &net.IPAddr{IP: ip.Destination.AsSlice()})
	return err
}
