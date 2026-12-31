package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/xmapst/xtun/internal/network/mipstack"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/telemetry/trace"
)

var _ inbound.Inbound = (*Inbound)(nil)

// Inbound 在 TUN 设备与 mipstack 之间传递 IP 包，并将会话交给入站处理器。
type Inbound struct {
	device      io.ReadWriter
	mtu         uint32
	ready       chan session
	started     chan struct{}
	closeDevice func() error
}

// Close 关闭设备，重复调用返回首次关闭的结果。
func (t *Inbound) Close() error { return t.closeDevice() }

// Started 返回在协议栈启动并提交收发任务后关闭的通道。
func (t *Inbound) Started() <-chan struct{} { return t.started }

// Run 启动协议栈，在退出前等待收发循环和已分发的会话结束。
func (t *Inbound) Run(parent context.Context, h inbound.Handler) error {
	defer t.Close()
	// 混杂模式接受非本地目标，转发端点以原始目标地址作为回包源地址。
	config := mipstack.Config{MTU: t.mtu, Promiscuous: true}
	if t.mtu != 0 && t.mtu < 1280 {
		config.Routes = []mipstack.Route{{Destination: netip.PrefixFrom(netip.IPv4Unspecified(), 0)}}
	}
	s, err := mipstack.New(config)
	if err != nil {
		return fmt.Errorf("创建 TUN 协议栈失败 %w", err)
	}
	defer s.Close()

	group, ctx := errgroup.WithContext(parent)
	if err := t.registerForwarders(ctx, s, h); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("启动 TUN 协议栈失败 %w", err)
	}
	slog.Info("tun stack started")
	group.Go(func() error { return t.readPackets(ctx, s) })
	group.Go(func() error { return t.writePackets(ctx, s) })
	close(t.started)

	// TCP 握手由协议栈异步完成。只在这里启动会话，避免退出时仍有回调添加任务。
	var sessions sync.WaitGroup
	for {
		select {
		case client := <-t.ready:
			sessions.Go(func() { client.serve(ctx, h) })
		case <-ctx.Done():
			_ = t.Close()
			_ = s.Close()
			err := group.Wait()
			sessions.Wait()
			if parent.Err() != nil || errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

func (t *Inbound) readPackets(ctx context.Context, s *mipstack.Stack) error {
	readPacket := t.readPacket
	size := maxPacketSize
	if device, ok := t.device.(*vnetDevice); ok {
		readPacket = device.readPacket
		size += vnetHeaderSize
	}
	buf := make([]byte, size)
	var packets [1][]byte
	for ctx.Err() == nil {
		packet, err := readPacket(buf)
		if err != nil {
			return fmt.Errorf("读取 TUN 失败 %w", err)
		}
		if len(packet) == 0 {
			continue
		}
		packets[0] = packet
		if _, err := s.Write(packets[:], 0); err != nil {
			return fmt.Errorf("写入 TUN 协议栈失败 %w", err)
		}
	}
	return nil
}

func (t *Inbound) readPacket(buffer []byte) ([]byte, error) {
	n, err := t.device.Read(buffer)
	if err != nil {
		return nil, err
	}
	return buffer[:n], nil
}

func (t *Inbound) writePackets(ctx context.Context, s *mipstack.Stack) error {
	if device, ok := t.device.(*vnetDevice); ok {
		write := device.writePackets
		var packets [vnetMaxSegments][]byte
		for ctx.Err() == nil {
			if err := s.WritePacketBatchTo(packets[:], write); err != nil {
				return fmt.Errorf("写入 TUN 失败 %w", err)
			}
		}
		return nil
	}
	for ctx.Err() == nil {
		if _, err := s.WritePacketsTo(t.device); err != nil {
			return fmt.Errorf("写入 TUN 失败 %w", err)
		}
	}
	return nil
}

type session struct {
	meta          inbound.Metadata
	conn          net.Conn
	network       string
	forwardPacket func(inbound.PacketSession) error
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
		packet := inbound.PacketSession{Metadata: meta, Conn: c.conn}
		if c.forwardPacket != nil {
			err = c.forwardPacket(packet)
		} else {
			err = h.HandlePacket(ctx, packet)
		}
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

func (t *Inbound) registerForwarders(ctx context.Context, s *mipstack.Stack, h inbound.Handler) error {
	_, err := mipstack.NewTCPForwarder(s, mipstack.TCPForwarderOptions{MaxInFlight: 1024}, func(req *mipstack.TCPForwarderRequest) {
		if ctx.Err() != nil {
			return
		}
		client := t.startSession(req.Flow(), "tcp")
		start := time.Now()
		conn, err := req.Accept(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("tcp handshake failed", slog.Uint64("trace_id", client.meta.TraceID), slog.Duration("elapsed", time.Since(start)), slog.String("error", err.Error()))
			}
			return
		}
		slog.Debug("tcp handshake completed", slog.Uint64("trace_id", client.meta.TraceID), slog.Duration("elapsed", time.Since(start)))
		client.conn = conn
		t.dispatch(ctx, client)
	})
	if err != nil {
		return fmt.Errorf("注册 TUN TCP 转发失败 %w", err)
	}
	echo, _ := h.(interface {
		HandleICMP(*mipstack.ICMPForwarderResponder)
	})
	_, err = mipstack.NewICMPForwarder(s, mipstack.ICMPForwarderOptions{}, func(req *mipstack.ICMPForwarderRequest) {
		if echo == nil || ctx.Err() != nil || !req.Message().IsEchoRequest() {
			_ = req.Drop()
			return
		}
		if reply, err := req.Detach(); err == nil {
			echo.HandleICMP(reply)
		}
	})
	if err != nil {
		return fmt.Errorf("注册 TUN ICMP 转发失败 %w", err)
	}
	prepare, _ := h.(interface {
		PreparePacket(context.Context, inbound.Metadata, inbound.PacketRequest) (func(inbound.PacketSession) error, error)
	})
	_, err = mipstack.NewUDPForwarder(s, mipstack.UDPForwarderOptions{}, func(req *mipstack.UDPForwarderRequest) {
		if ctx.Err() != nil {
			return
		}
		client := t.startSession(req.Flow(), "udp")
		if prepare != nil {
			forward, err := prepare.PreparePacket(ctx, client.meta, req)
			if err != nil && ctx.Err() == nil {
				slog.Warn("udp reject reply failed", slog.Uint64("trace_id", client.meta.TraceID), slog.String("error", err.Error()))
			}
			if forward == nil {
				return
			}
			client.forwardPacket = forward
		}
		conn, err := req.Accept()
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("udp endpoint failed", slog.Uint64("trace_id", client.meta.TraceID), slog.String("error", err.Error()))
			}
			return
		}
		client.conn = conn
		t.dispatch(ctx, client)
	})
	if err != nil {
		return fmt.Errorf("注册 TUN UDP 转发失败 %w", err)
	}
	return nil
}

func (t *Inbound) startSession(flow mipstack.ForwarderFlow, network string) session {
	meta := inbound.Metadata{
		Protocol: "tun", Entry: "tun", Source: flow.Source, Destination: flow.Destination.String(),
		DSCP: flow.DSCP, HasDSCP: true,
	}
	meta.StartTrace()
	proto := byte(mipstack.ProtocolTCP)
	if network == "udp" {
		proto = mipstack.ProtocolUDP
	}
	packetFlow := trace.Flow{Protocol: proto, Source: flow.Source, Destination: flow.Destination}
	slog.Debug("tun session requested", packetFlow.Attr(), slog.Uint64("trace_id", meta.TraceID), slog.String("network", network),
		slog.String("source", meta.Source.String()), slog.String("destination", meta.Destination))
	return session{meta: meta, network: network}
}

// New 接管不带包信息头的 TUN 设备。设备每次读写一个 IP 包，关闭时必须能中断读写。
func New(device io.ReadWriteCloser, mtu uint32) *Inbound {
	return &Inbound{
		device:      device,
		mtu:         mtu,
		ready:       make(chan session),
		started:     make(chan struct{}),
		closeDevice: sync.OnceValue(device.Close),
	}
}
