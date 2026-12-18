// Package outbound 负责建立带防环路标记的直连套接字。
package outbound

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Dialer 根据网络类型和目标地址建立连接。
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// DirectOutbound 为直连流量和 DNS 查询设置相同的防环路标记。
type DirectOutbound struct {
	dialer net.Dialer
	mark   int
	// CheckDestination 在域名解析后、连接建立前检查实际目标。
	CheckDestination func(network, address string) error
}

var _ Dialer = (*DirectOutbound)(nil)

// NewDirectDialer 创建使用指定 SO_MARK 的直连拨号器。
func NewDirectDialer(mark int) *DirectOutbound {
	d := &DirectOutbound{mark: mark}
	d.dialer.Timeout = 10 * time.Second
	d.dialer.Control = d.control
	// DNS 使用独立的拨号器，避免解析器递归调用自身。
	dns := &net.Dialer{Timeout: d.dialer.Timeout, Control: d.control}
	d.dialer.Resolver = &net.Resolver{PreferGo: true, Dial: dns.DialContext}
	return d
}

// DialContext 在 ctx 限定的时间内建立到目标地址的直连套接字。
func (d *DirectOutbound) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, address)
}

func (d *DirectOutbound) control(network, address string, rc syscall.RawConn) error {
	if d.CheckDestination != nil {
		if err := d.CheckDestination(network, address); err != nil {
			return err
		}
	}
	var setErr error
	if err := rc.Control(func(fd uintptr) {
		setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, d.mark)
	}); err != nil {
		return err
	}
	return setErr
}
