// Package socks5 建立 SOCKS5 CONNECT 隧道和 UDP 关联。
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"

	"github.com/xmapst/xtun/internal/network/dialer"
	wire "github.com/xmapst/xtun/internal/proxy/internal/socks5"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/outbound/internal/upstream"
)

type client struct {
	upstream.Client
}

// DialContext 通过 SOCKS5 建立 TCP 隧道或 UDP 关联。
func (p client) DialContext(ctx context.Context, network, address string) (outbound.Connection, error) {
	if network != "tcp" && network != "udp" {
		return outbound.Connection{}, p.Unsupported(network)
	}
	host, port, err := p.Target(network, address)
	if err != nil {
		return outbound.Connection{}, err
	}
	targetAddress := wire.Address{Host: host, Port: port}
	target, err := targetAddress.AppendTo(nil)
	if err != nil {
		return outbound.Connection{}, err
	}

	var relay net.Conn
	tcp, err := p.Handshake(ctx, func(ctx context.Context, conn net.Conn) error {
		if err := p.authenticate(conn); err != nil {
			return err
		}
		if network == "tcp" {
			_, err := socks5Command(conn, 1, target)
			return err
		}
		bound, err := socks5Command(conn, 3, []byte{1, 0, 0, 0, 0, 0, 0})
		if err != nil {
			return err
		}
		if bound.Port == 0 {
			return errors.New("SOCKS5 上游返回了无效的 UDP 中继端口")
		}
		if ip, err := netip.ParseAddr(bound.Host); err == nil && ip.IsUnspecified() {
			// 有些代理用通配地址表示应使用 TCP 控制连接的对端。
			bound.Host, _, err = net.SplitHostPort(conn.RemoteAddr().String())
			if err != nil {
				return err
			}
		}
		relay, err = p.Dialer.DialContext(ctx, "udp", bound.String())
		return err
	})
	if err != nil {
		if relay != nil {
			_ = relay.Close()
		}
		return outbound.Connection{}, err
	}
	if relay == nil {
		return outbound.Connection{Conn: tcp}, nil
	}
	udp := &socks5UDPConn{Conn: relay, control: tcp, header: append([]byte{0, 0, 0}, target...)}
	go func() {
		_, _ = io.Copy(io.Discard, tcp)
		_ = udp.Close()
	}()
	return outbound.Connection{Conn: udp}, nil
}

func (p client) authenticate(conn net.Conn) error {
	method := byte(0)
	if p.User != nil {
		method = 2
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply != [2]byte{5, method} {
		return errors.New("SOCKS5 上游拒绝所配置的认证方式")
	}
	if method == 0 {
		return nil
	}
	user := p.User.Username()
	password, _ := p.User.Password()
	request := append([]byte{1, byte(len(user))}, user...)
	request = append(request, byte(len(password)))
	request = append(request, password...)
	if _, err := conn.Write(request); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return err
	}
	if reply != [2]byte{1, 0} {
		return errors.New("SOCKS5 上游认证失败")
	}
	return nil
}

type socks5UDPConn struct {
	net.Conn
	control net.Conn
	header  []byte
	readMu  sync.Mutex
	buf     [65535]byte
}

// ReadPacket 解封装一份 UDP 响应并返回报文声明的来源。
func (c *socks5UDPConn) ReadPacket(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		n, err := c.Conn.Read(c.buf[:])
		if err != nil {
			return 0, nil, err
		}
		source, payload := wire.ParsePacket(c.buf[:n])
		if source.Port != 0 {
			return copy(p, payload), source, nil
		}
	}
}

// Read 读取解封装后的 UDP 负载。
func (c *socks5UDPConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadPacket(p)
	return n, err
}

// Write 将负载封装为发往目标的 SOCKS5 UDP 报文。
func (c *socks5UDPConn) Write(p []byte) (int, error) {
	packet := make([]byte, len(c.header)+len(p))
	copy(packet, c.header)
	copy(packet[len(c.header):], p)
	n, err := c.Conn.Write(packet)
	return max(0, n-len(c.header)), err
}

// Close 关闭 UDP 中继连接和 TCP 控制连接。
func (c *socks5UDPConn) Close() error {
	return errors.Join(c.Conn.Close(), c.control.Close())
}

// New 创建 SOCKS5 出站，并校验可选的用户名和密码。
func New(connector dialer.Connector, check dialer.CheckDestination, address string, user *url.Userinfo) (outbound.Outbound, error) {
	proxyClient, err := upstream.NewClient(outbound.Info{Type: "socks5", Address: address}, connector, check, user)
	if err != nil {
		return nil, err
	}
	if user != nil {
		username := user.Username()
		password, _ := user.Password()
		if len(username) == 0 || len(username) > 255 || len(password) == 0 || len(password) > 255 {
			return nil, errors.New("SOCKS5 上游用户名和密码长度均须为 1 至 255 字节")
		}
	}
	return client{proxyClient}, nil
}

func socks5Command(conn net.Conn, command byte, address []byte) (wire.Address, error) {
	if _, err := conn.Write(append([]byte{5, command, 0}, address...)); err != nil {
		return wire.Address{}, err
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return wire.Address{}, err
	}
	if reply[0] != 5 || reply[2] != 0 {
		return wire.Address{}, errors.New("SOCKS5 上游响应无效")
	}
	if reply[1] != 0 {
		return wire.Address{}, fmt.Errorf("SOCKS5 上游请求失败，状态码 %d", reply[1])
	}
	atyp := reply[3]
	var raw [258]byte
	var offset int
	if atyp == 3 {
		if _, err := io.ReadFull(conn, raw[:1]); err != nil {
			return wire.Address{}, err
		}
		offset = 1
	}
	size := wire.AddressSize(atyp, raw[0])
	if size == 0 {
		return wire.Address{}, errors.New("SOCKS5 上游响应的地址类型或长度无效")
	}
	if _, err := io.ReadFull(conn, raw[offset:size+2]); err != nil {
		return wire.Address{}, err
	}
	return wire.DecodeAddress(atyp, raw[:size+2]), nil
}
