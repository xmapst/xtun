package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/trace"
)

var _ inbound.Inbound = (*Inbound)(nil)

// Inbound 在 TUN 设备与 gVisor 之间传递 IP 包，并将会话交给入站处理器。
type Inbound struct {
	device      io.ReadWriter
	link        *channel.Endpoint
	ready       chan session
	closeDevice func() error
}

// New 接管不带包信息头的 TUN 设备。设备每次读写一个 IP 包，关闭时必须能中断读写。
func New(device io.ReadWriteCloser, mtu uint32) *Inbound {
	return &Inbound{
		device:      device,
		link:        channel.New(1024, mtu, ""),
		ready:       make(chan session),
		closeDevice: sync.OnceValue(device.Close),
	}
}

// Close 关闭设备，重复调用返回首次关闭的结果。
func (t *Inbound) Close() error { return t.closeDevice() }

// Run 启动协议栈，在退出前等待收发循环和已分发的会话结束。
func (t *Inbound) Run(parent context.Context, h inbound.Handler) error {
	defer t.Close()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer s.Destroy()
	defer t.link.Close()
	if err := t.configureStack(s); err != nil {
		return err
	}

	group, ctx := errgroup.WithContext(parent)
	t.registerForwarders(ctx, s)
	slog.Info("tun stack started", slog.Bool("all_packets", true))
	group.Go(func() error { return t.readPackets(ctx) })
	group.Go(func() error { return t.writePackets(ctx) })

	// TCP 握手由协议栈异步完成。只在这里启动会话，避免退出时仍有回调添加任务。
	var sessions sync.WaitGroup
	for {
		select {
		case client := <-t.ready:
			sessions.Go(func() { client.serve(ctx, h) })
		case <-ctx.Done():
			_ = t.Close()
			err := group.Wait()
			sessions.Wait()
			if parent.Err() != nil || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

func (t *Inbound) configureStack(s *stack.Stack) error {
	const nic = 1
	if err := s.CreateNIC(nic, t.link); err != nil {
		return fmt.Errorf("创建虚拟网卡失败 %s", err)
	}
	// 接受原始目标地址的包，并允许以该地址作为回包源地址。
	if err := s.SetPromiscuousMode(nic, true); err != nil {
		return fmt.Errorf("启用混杂模式失败 %s", err)
	}
	if err := s.SetSpoofing(nic, true); err != nil {
		return fmt.Errorf("允许使用原始目标地址失败 %s", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	return nil
}

func (t *Inbound) readPackets(ctx context.Context) error {
	var count uint64
	buf := make([]byte, maxPacketSize)
	for ctx.Err() == nil {
		n, err := t.device.Read(buf)
		if err != nil {
			return fmt.Errorf("读取 TUN 失败 %w", err)
		}
		if n == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			slog.Warn("invalid tun packet", slog.Int("ip_version", int(buf[0]>>4)), slog.Int("bytes", n))
			continue
		}
		count++
		Packet(buf[:n]).trace("read", count)
		// MakeWithData 复制报文，协议栈可在下一次设备读取后继续持有它。
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
		t.link.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return nil
}

func (t *Inbound) writePackets(ctx context.Context) error {
	var count uint64
	for {
		pkt := t.link.ReadContext(ctx)
		if pkt == nil {
			return nil
		}
		view := pkt.ToView()
		pkt.DecRef()
		n, err := t.device.Write(view.AsSlice())
		if err == nil && n != view.Size() {
			err = io.ErrShortWrite
		}
		if err == nil {
			count++
			Packet(view.AsSlice()).trace("write", count)
		}
		view.Release()
		if err != nil {
			return fmt.Errorf("写入 TUN 失败 %w", err)
		}
	}
}

type session struct {
	meta    inbound.Metadata
	conn    net.Conn
	network string
}

func (c session) serve(ctx context.Context, h inbound.Handler) {
	defer c.conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.conn.Close() })
	defer stop()

	meta := c.meta
	start := time.Now()
	defer func() {
		slog.Debug("tun session closed", slog.Uint64("trace_id", meta.TraceID), slog.Duration("elapsed", time.Since(start)))
	}()
	var err error
	if c.network == "tcp" {
		err = h.HandleConn(ctx, inbound.ConnSession{Metadata: meta, Conn: c.conn})
	} else {
		err = h.HandlePacket(ctx, inbound.PacketSession{Metadata: meta, Conn: c.conn})
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) {
		slog.Warn("tun session failed", slog.Uint64("trace_id", meta.TraceID), slog.String("network", c.network),
			slog.String("source", meta.Source.String()), slog.String("destination", meta.Destination),
			slog.String("error", err.Error()))
	}
}

func (t *Inbound) dispatch(ctx context.Context, client session) {
	select {
	case t.ready <- client:
	case <-ctx.Done():
		_ = client.conn.Close()
	}
}

func (t *Inbound) registerForwarders(ctx context.Context, s *stack.Stack) {
	tcpForwarder := tcp.NewForwarder(s, 0, 1024, func(req *tcp.ForwarderRequest) {
		if ctx.Err() != nil {
			req.Complete(false)
			return
		}
		client := t.startSession(req.ID(), "tcp")
		start := time.Now()
		var wq waiter.Queue
		ep, err := req.CreateEndpoint(&wq)
		req.Complete(err != nil && ctx.Err() == nil)
		if err != nil {
			slog.Warn("tcp handshake failed", slog.Uint64("trace_id", client.meta.TraceID), slog.Duration("elapsed", time.Since(start)), slog.String("error", err.String()))
			return
		}
		slog.Debug("tcp handshake completed", slog.Uint64("trace_id", client.meta.TraceID), slog.Duration("elapsed", time.Since(start)))
		client.conn = gonet.NewTCPConn(&wq, ep)
		t.dispatch(ctx, client)
	})
	udpForwarder := udp.NewForwarder(s, func(req *udp.ForwarderRequest) bool {
		client := t.startSession(req.ID(), "udp")
		// 同步注册端点并入队首包，后续同一流的报文直接进入此端点。
		var wq waiter.Queue
		ep, err := req.CreateEndpoint(&wq)
		if err != nil {
			slog.Warn("udp endpoint failed", slog.Uint64("trace_id", client.meta.TraceID), slog.String("error", err.String()))
			return false
		}
		client.conn = gonet.NewUDPConn(&wq, ep)
		t.dispatch(ctx, client)
		return true
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
}

func (t *Inbound) startSession(id stack.TransportEndpointID, network string) session {
	meta := inbound.Metadata{Protocol: "tun", Source: id.Remote, Destination: id.Local.String()}
	meta.StartTrace()
	proto := byte(tcp.ProtocolNumber)
	if network == "udp" {
		proto = byte(udp.ProtocolNumber)
	}
	flow := trace.Flow{Protocol: proto, Source: id.Remote, Destination: id.Local}
	slog.Debug("tun session requested", flow.Attr(), slog.Uint64("trace_id", meta.TraceID), slog.String("network", network),
		slog.String("source", meta.Source.String()), slog.String("destination", meta.Destination))
	return session{meta: meta, network: network}
}
