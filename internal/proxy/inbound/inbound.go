// Package inbound 定义 Mixed 和 TUN 共用的会话类型与处理接口。
package inbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
)

// Inbound 接收网络流量并把建立的会话交给 Handler。
type Inbound interface {
	Run(context.Context, Handler) error
	Close() error
}

// Handler 同步接管会话，返回后由入口关闭客户端连接。
type Handler interface {
	HandleConn(context.Context, ConnSession) error
	HandlePacket(context.Context, PacketSession) error
}

var nextTrace atomic.Uint64

// Metadata 记录会话标识、入站协议、客户端地址和拨号目标。
type Metadata struct {
	TraceID  uint64
	Protocol string
	// InboundPort 是接收入站连接的监听端口，透明入口为零。
	InboundPort uint16
	// Source 是用于路由的客户端地址，可信 PROXY 声明可覆盖该值。
	Source      netip.AddrPort
	Peer        netip.AddrPort
	Destination string
	// Domain 是透明入站识别出的域名，用于路由匹配。
	Domain          string
	SniffedProtocol string
	Entry           string
	// DSCP 是透明入站首包的差分服务码点。HasDSCP 区分零值和缺失。
	DSCP    uint8
	HasDSCP bool
	// Proxied 表示当前数据连接携带了可信的 PROXY 地址声明。
	Proxied       bool
	AssociationID uint64
}

// SourceText 省略无端口协议的占位端口。
func (m Metadata) SourceText() string {
	if m.Source.Port() == 0 && m.Source.IsValid() {
		return m.Source.Addr().String()
	}
	return m.Source.String()
}

// StartTrace 为本次会话分配进程内唯一的追踪标识。
func (m *Metadata) StartTrace() {
	m.TraceID = nextTrace.Add(1)
}

// ConnSession 携带 TCP 连接、握手期间预读的数据和可选的协议回调。
type ConnSession struct {
	Metadata
	Conn net.Conn
	// Reader 包含协议握手时预读的字节。透明连接未预读时为空。
	Reader io.Reader
	// Reply 在拨号后发送协议应答。
	Reply func(error) error
	// RequestBytes 是明文 HTTP 解析阶段已消费的请求字节数。
	RequestBytes int64
	// Exchange 供明文 HTTP 使用。响应写入给定的 writer，正文消费量由可选回调记录。
	Exchange func(ctx context.Context, upstream net.Conn, client io.Writer, received func(int64)) error
}

// PacketRequest 只在透明 UDP 首包回调中有效。延迟拒绝时仅保留独立的 ICMP 应答。
type PacketRequest interface {
	Payload() []byte
	Reject() error
	PortUnreachableReply() func() error
}

// PacketSession 表示一条已连接的 UDP 流，读写时保留报文边界。
type PacketSession struct {
	Metadata
	Conn net.Conn
	// OnSource 提供 UDP 回包来源，供客户端协议封装使用。
	OnSource func(net.Addr)
}
