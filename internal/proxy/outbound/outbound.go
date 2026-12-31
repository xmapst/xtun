// Package outbound 定义会话转发使用的出站接口。
package outbound

import (
	"context"
	"errors"
	"net"
)

// Info 描述出站类型、绑定网卡和可选的上游地址。地址中不含凭据。
type Info struct {
	Name      string `json:"name,omitempty"`
	Type      string `json:"type"`
	Address   string `json:"address,omitempty"`
	Interface string `json:"interface,omitempty"`
	Pool      string `json:"pool,omitempty"`
}

// Connection 包含可供转发的连接和已知的实际目标。通过出站池拨号时 Member 指向选中的只读成员信息。
type Connection struct {
	Conn   net.Conn
	Target net.Addr
	Member *Info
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
