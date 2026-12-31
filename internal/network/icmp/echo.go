// Package icmp 负责 TUN 回显请求的真实出站和错误报文回译。
package icmp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/network/mipstack"
)

// Client 只按地址族和 IPv4 分片策略共享套接字。每个报文单独携带网卡和跳数，
// 并发 traceroute 不会相互覆盖 TTL。零值可用。
type Client struct {
	mu      sync.Mutex
	sockets [3]*socket
	closed  bool
	readers sync.WaitGroup
}

type socket struct {
	conn    *net.IPConn
	v4      *ipv4.PacketConn
	v6      *ipv6.PacketConn
	mu      sync.Mutex
	pending map[uint32]*exchange
}

type exchange struct {
	target netip.Addr
	data   []byte
	result chan Response
}

type Response struct {
	Message  mipstack.ICMPMessage
	HopLimit int
}

func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	for _, s := range c.sockets {
		if s != nil {
			_ = s.conn.Close()
		}
	}
	c.mu.Unlock()
	c.readers.Wait()
}

func (c *Client) open(ctx context.Context, mark uint32, v6, df bool) (*socket, error) {
	index, network, address := 0, "ip4:icmp", "0.0.0.0"
	if v6 {
		index, network, address = 2, "ip6:ipv6-icmp", "::"
	} else if df {
		index = 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	if s := c.sockets[index]; s != nil {
		return s, nil
	}
	d := dialer.New(dialer.Config{RoutingMark: mark})
	pc, err := d.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	s := &socket{conn: pc.(*net.IPConn), pending: make(map[uint32]*exchange)}
	if v6 {
		s.v6 = ipv6.NewPacketConn(pc)
		err = s.v6.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagDst, true)
	} else {
		s.v4 = ipv4.NewPacketConn(pc)
		err = s.v4.SetControlMessage(ipv4.FlagTTL|ipv4.FlagDst, true)
	}
	if err == nil {
		err = socketOptions(s.conn, v6, df)
	}
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	c.sockets[index] = s
	c.readers.Go(func() {
		defer pc.Close()
		s.receive()
		c.mu.Lock()
		c.sockets[index] = nil
		c.mu.Unlock()
	})
	return s, nil
}

func socketOptions(conn *net.IPConn, v6, df bool) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		optErr = setFragmentation(int(fd), v6, df)
	})
	return errors.Join(err, optErr)
}

// 保留 IPv4 DF，禁止代理代替 IPv6 客户端分片。忽略先前缓存的路径 MTU，
// 使链路上的路由器仍能向发起本次探测的客户端报告准确的限制。
func setFragmentation(fd int, v6, df bool) error {
	if v6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE); err != nil {
			return err
		}
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	}
	policy := unix.IP_PMTUDISC_DONT
	if df {
		policy = unix.IP_PMTUDISC_PROBE
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, policy)
}

func control(ip mipstack.IPPacket, device string) ([]byte, error) {
	var index int
	if device != "" {
		dev, err := net.InterfaceByName(device)
		if err != nil {
			return nil, err
		}
		index = dev.Index
	}
	if ip.Destination.Is6() {
		return (&ipv6.ControlMessage{HopLimit: ip.HopLimit, TrafficClass: ip.TrafficClass, IfIndex: index}).Marshal(), nil
	}
	oob := (&ipv4.ControlMessage{IfIndex: index}).Marshal()
	for _, opt := range []struct {
		kind  int32
		value int
	}{{unix.IP_TTL, ip.HopLimit}, {unix.IP_TOS, ip.TrafficClass}} {
		part := make([]byte, unix.CmsgSpace(4))
		h := unix.Cmsghdr{Level: unix.IPPROTO_IP, Type: opt.kind}
		h.SetLen(unix.CmsgLen(4))
		if _, err := binary.Encode(part, binary.NativeEndian, h); err != nil {
			return nil, err
		}
		binary.NativeEndian.PutUint32(part[unix.CmsgLen(0):], uint32(opt.value))
		oob = append(oob, part...)
	}
	return oob, nil
}

// Echo 替换出站的 ID 和序号以区分不同客户端的重叠请求。只有收到可关联的
// 真实回显或网络错误才返回成功。返回的 n 为实际发出的 ICMP 字节数。
func (c *Client) Echo(ctx context.Context, mark uint32, device string, ip mipstack.IPPacket, request []byte) (Response, int, error) {
	if len(request) < 8 || ip.HopLimit < 1 {
		return Response{}, 0, unix.EINVAL
	}
	oob, err := control(ip, device)
	if err != nil {
		return Response{}, 0, err
	}
	s, err := c.open(ctx, mark, ip.Destination.Is6(), ip.DontFragment)
	if err != nil {
		return Response{}, 0, err
	}
	body := slices.Clone(request)
	clear(body[2:4])
	x := &exchange{target: ip.Destination, data: body[8:], result: make(chan Response, 1)}
	s.mu.Lock()
	var token uint32
	for {
		rand.Read(body[4:8])
		token = binary.BigEndian.Uint32(body[4:8])
		if s.pending[token] == nil {
			break
		}
	}
	s.pending[token] = x
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.pending, token); s.mu.Unlock() }()
	if s.v4 != nil {
		binary.BigEndian.PutUint16(body[2:4], mipstack.InternetChecksum(body))
	}
	if err = ctx.Err(); err != nil {
		return Response{}, 0, err
	}
	n, _, err := s.conn.WriteMsgIP(body, oob, &net.IPAddr{IP: ip.Destination.AsSlice()})
	if err != nil {
		return Response{}, n, err
	}
	select {
	case <-ctx.Done():
		return Response{}, n, ctx.Err()
	case reply := <-x.result:
		return reply, n, nil
	}
}

func (s *socket) receive() {
	buf := make([]byte, 65535)
	for {
		var ip mipstack.IPPacket
		if s.v4 != nil {
			n, cm, _, err := s.v4.ReadFrom(buf)
			if err != nil {
				return
			}
			if cm == nil {
				continue
			}
			ip.Source, _ = netip.AddrFromSlice(cm.Src)
			ip.Destination, _ = netip.AddrFromSlice(cm.Dst)
			ip.Protocol, ip.HopLimit, ip.Payload = mipstack.ProtocolICMPv4, cm.TTL, buf[:n]
		} else {
			n, cm, _, err := s.v6.ReadFrom(buf)
			if err != nil {
				return
			}
			if cm == nil {
				continue
			}
			ip.Source, _ = netip.AddrFromSlice(cm.Src)
			ip.Destination, _ = netip.AddrFromSlice(cm.Dst)
			ip.Protocol, ip.HopLimit, ip.Payload = mipstack.ProtocolICMPv6, cm.HopLimit, buf[:n]
		}
		ip.Source, ip.Destination = ip.Source.Unmap(), ip.Destination.Unmap()
		s.deliver(ip)
	}
}

func (s *socket) deliver(ip mipstack.IPPacket) {
	msg, err := ip.ICMPMessage()
	if err != nil || ip.HopLimit == 0 {
		return
	}
	target, original := msg.Source, ip.Payload
	if !msg.IsEchoReply() {
		e, err := msg.ICMPError()
		if err != nil || e.QuotedSource != ip.Destination || int(e.QuotedProtocol) != ip.Protocol || len(e.QuotedPayload) < 8 {
			return
		}
		target, original = e.QuotedTarget, e.QuotedPayload
		want := byte(mipstack.ICMPv4TypeEchoRequest)
		if target.Is6() {
			want = mipstack.ICMPv6TypeEchoRequest
		}
		if original[0] != want || original[1] != 0 {
			return
		}
	}
	token := binary.BigEndian.Uint32(original[4:8])
	s.mu.Lock()
	x := s.pending[token]
	s.mu.Unlock()
	if x == nil || x.target != target {
		return
	}
	if msg.IsEchoReply() {
		if !bytes.Equal(original[8:], x.data) {
			return
		}
	} else if !bytes.HasPrefix(x.data, original[8:]) {
		return
	}
	msg.Body = slices.Clone(msg.Body)
	select {
	case x.result <- Response{msg, ip.HopLimit}:
	default:
	}
}
