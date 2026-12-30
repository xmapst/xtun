package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	sniffTimeout = 40 * time.Millisecond
	sniffLimit   = 16 << 10
)

var errSniffComplete = errors.New("transparent TLS inspection complete")

type sniffConn struct {
	net.Conn
	reader io.Reader
}

func (c sniffConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (sniffConn) Write([]byte) (int, error)    { return 0, errSniffComplete }
func (sniffConn) Close() error                 { return nil }

// sniffTCP 限时读取 TUN 会话的前缀以识别域名，并返回可重放所有已读数据的读取器。
func sniffTCP(ctx context.Context, conn net.Conn) (string, io.Reader) {
	if ctx.Err() != nil {
		return "", nil
	}
	deadline := time.Now().Add(sniffTimeout)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return "", nil
	}
	defer conn.SetReadDeadline(time.Time{})

	var prefix bytes.Buffer
	reader := bufio.NewReader(io.TeeReader(io.LimitReader(conn, sniffLimit), &prefix))
	var domain string
	if first, err := reader.Peek(1); err == nil {
		switch first[0] {
		case 0x16:
			domain = sniffTLS(conn, reader)
		case 'C', 'D', 'G', 'H', 'O', 'P', 'T':
			if request, err := http.ReadRequest(reader); err == nil {
				domain = request.Host
				if host, _, err := net.SplitHostPort(domain); err == nil {
					domain = host
				}
			}
		}
	}
	if prefix.Len() == 0 {
		return domain, nil
	}
	return domain, io.MultiReader(bytes.NewReader(prefix.Bytes()), conn)
}

func sniffTLS(conn net.Conn, reader io.Reader) string {
	var domain string
	config := tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		domain = hello.ServerName
		return nil, errSniffComplete
	}}
	// 读取 ClientHello 后即结束解析，保持上游收到的握手字节完整。
	_ = tls.Server(sniffConn{Conn: conn, reader: reader}, &config).Handshake()
	return domain
}
