// Package http 建立 HTTP CONNECT 上游隧道。
package http

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/outbound/internal/upstream"
)

type client struct {
	upstream.Client
}

// DialContext 通过 HTTP CONNECT 建立到目标的 TCP 隧道。
func (p client) DialContext(ctx context.Context, network, address string) (outbound.Connection, error) {
	if network != "tcp" {
		return outbound.Connection{}, p.Unsupported(network)
	}
	host, port, err := p.Target(network, address)
	if err != nil {
		return outbound.Connection{}, err
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	req := &stdhttp.Request{
		Method: stdhttp.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: make(stdhttp.Header),
	}
	if p.User != nil {
		password, _ := p.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(p.User.Username() + ":" + password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}

	var reader *bufio.Reader
	conn, err := p.Handshake(ctx, func(_ context.Context, conn net.Conn) error {
		if err := req.Write(conn); err != nil {
			return err
		}
		reader = bufio.NewReader(io.LimitReader(conn, 64<<10))
		response := textproto.NewReader(reader)
		for {
			line, err := response.ReadLine()
			if err != nil {
				return fmt.Errorf("读取 HTTP CONNECT 响应失败: %w", err)
			}
			version, rest, _ := strings.Cut(line, " ")
			code, _, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
			status, err := strconv.Atoi(code)
			if _, _, ok := stdhttp.ParseHTTPVersion(version); !ok || len(code) != 3 || err != nil || status < 100 {
				return errors.New("无效的 HTTP CONNECT 响应状态")
			}
			if status >= 300 || status == 101 {
				return fmt.Errorf("HTTP CONNECT 失败，状态码 %d", status)
			}
			// CONNECT 成功后直接进入 TCP 隧道，响应头不定义隧道的数据长度。
			if _, err = response.ReadMIMEHeader(); err != nil {
				return errors.New("无效的 HTTP CONNECT 响应头")
			}
			if status >= 200 {
				return nil
			}
		}
	})
	if err != nil {
		return outbound.Connection{}, err
	}
	if reader.Buffered() != 0 {
		conn = &bufferedConn{Conn: conn, reader: reader}
	}
	return outbound.Connection{Conn: conn}, nil
}

type bufferedConn struct {
	net.Conn
	mu     sync.Mutex
	reader *bufio.Reader
}

// Read 先读取 CONNECT 握手期间缓冲的上游数据。
func (c *bufferedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if n := c.reader.Buffered(); n != 0 {
		n, err := c.reader.Read(p[:min(len(p), n)])
		c.mu.Unlock()
		return n, err
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// CloseWrite 将写端半关闭委托给底层连接。
func (c *bufferedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Close()
}

// New 创建 HTTP CONNECT 出站。
func New(connector dialer.Connector, check dialer.CheckDestination, address string, user *url.Userinfo) (outbound.Outbound, error) {
	proxyClient, err := upstream.NewClient(outbound.Info{Type: "http", Address: address}, connector, check, user)
	if err != nil {
		return nil, err
	}
	if user != nil && strings.Contains(user.Username(), ":") {
		return nil, errors.New("HTTP 上游用户名不能包含冒号")
	}
	return client{proxyClient}, nil
}
