// Package upstream 提供上游代理共用的目标校验和握手超时。
package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// Client 持有 HTTP 和 SOCKS5 出站使用的底层代理配置。
type Client struct {
	Upstream outbound.Info
	Dialer   dialer.Connector
	Check    dialer.CheckDestination
	User     *url.Userinfo
}

// Info 返回上游类型和地址。
func (c Client) Info() outbound.Info { return c.Upstream }

// Target 校验目标地址和管理端口限制。
func (c Client) Target(network, address string) (string, uint16, error) {
	host, port, err := splitTarget(address)
	if err == nil && c.Check != nil {
		err = c.Check(network, address)
	}
	return host, port, err
}

// Handshake 为整个隧道建立过程应用统一超时，并在取消时唤醒协议读写。
func (c Client) Handshake(ctx context.Context, exchange func(context.Context, net.Conn) error) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialer.DefaultTimeout)
	defer cancel()
	conn, err := c.Dialer.DialContext(ctx, "tcp", c.Upstream.Address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err == nil {
		err = exchange(ctx, conn)
	}
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil {
		err = conn.SetDeadline(time.Time{})
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Unsupported 返回包含当前上游类型和请求协议的错误。
func (c Client) Unsupported(network string) error {
	return fmt.Errorf("%w: %s %s", outbound.ErrUnsupportedNetwork, c.Upstream.Type, network)
}

// NewClient 校验上游地址并保存连接配置。
func NewClient(upstream outbound.Info, connector dialer.Connector, check dialer.CheckDestination, user *url.Userinfo) (Client, error) {
	if _, _, err := splitTarget(upstream.Address); err != nil {
		return Client{}, errors.New("出站地址需要主机名和有效的端口")
	}
	upstream.Interface = dialer.BoundInterface(connector)
	return Client{Upstream: upstream, Dialer: connector, Check: check, User: user}, nil
}

func splitTarget(address string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || host == "" ||
		strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r == 0x7f }) ||
		strings.ContainsAny(host, "/?#@") {
		return "", 0, errors.New("无效的目标主机或端口")
	}
	return host, uint16(n), nil
}
