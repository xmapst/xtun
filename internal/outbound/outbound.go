// Package outbound 定义会话转发使用的出站接口。
package outbound

import (
	"context"
	"errors"
	"net"
)

// Dialer 建立底层网络套接字。
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// CheckDestination 检查目标地址或底层套接字对端。
type CheckDestination func(network, address string) error

// Info 描述出站类型和可选的上游地址。地址中不含凭据。
type Info struct {
	Name    string `json:"name,omitempty"`
	Type    string `json:"type"`
	Address string `json:"address,omitempty"`
}

// Connection 包含可供转发的连接和已知的实际目标。
type Connection struct {
	Conn   net.Conn
	Target net.Addr
}

// Outbound 按协议建立 TCP 字节流或 UDP 数据报连接。
type Outbound interface {
	Info() Info
	DialContext(context.Context, string, string) (Connection, error)
}

// PacketReader 从出站代理读取一个数据报及其发送方地址。
type PacketReader interface {
	ReadPacket([]byte) (int, net.Addr, error)
}

// ErrUnsupportedNetwork 标记当前出站无法承载的网络协议。
var ErrUnsupportedNetwork = errors.New("出站不支持该网络协议")
