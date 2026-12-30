package mixed

import (
	"context"
	"errors"
	"fmt"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func (h *handshake) http() error {
	start := h.readPosition()
	req, err := http.ReadRequest(h.reader)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
		// 解析错误可能包含原始请求行或认证头，不能直接写入会话日志。
		return errors.New("无效的 HTTP 代理请求")
	}
	// HTTP 和 CONNECT 均忽略代理凭据，保留目标服务的 Authorization。
	h.stripHop(req.Header)
	req.URL.User = nil
	req.RequestURI = ""
	tunnel := req.Method == http.MethodConnect
	h.session.Reply = func(err error) error {
		if errors.Is(err, outbound.ErrRejected) {
			_, err = io.WriteString(h.client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return err
		}
		if err != nil {
			return h.badGateway()
		}
		if !tunnel {
			return nil
		}
		_, err = io.WriteString(h.client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		return err
	}
	if tunnel {
		if _, _, err := net.SplitHostPort(req.Host); err != nil {
			return err
		}
		h.session.Protocol = "connect"
		h.session.Destination = req.Host
		return nil
	}
	if req.URL.Scheme != "http" || req.URL.Hostname() == "" {
		return fmt.Errorf("需要绝对 HTTP 地址")
	}
	port := req.URL.Port()
	if port == "" {
		port = "80"
	}
	h.session.Protocol = "http"
	h.session.Destination = net.JoinHostPort(req.URL.Hostname(), port)
	h.session.RequestBytes = h.readPosition() - start
	req.Trailer.Del("Proxy-Authorization")
	req.Close = true
	// 每个请求使用已建立的直连套接字，避免 Transport 重新拨号。
	h.session.Exchange = func(ctx context.Context, up net.Conn, client io.Writer, received func(int64)) error {
		upstream := &httpExchangeConn{Conn: up, client: h.client}
		defer upstream.finish()
		if req.Body != nil && req.Body != http.NoBody {
			body := &requestBody{
				ReadCloser: req.Body, trailer: req.Trailer, position: h.readPosition, received: received,
			}
			req.Body = body
			defer func() {
				_ = h.client.SetReadDeadline(time.Now())
				_ = body.Close()
			}()
		}
		tr := http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) { return upstream, nil }}
		resp, err := tr.RoundTrip(req.WithContext(ctx))
		if err != nil {
			_ = h.badGateway()
			return err
		}
		defer resp.Body.Close()
		slog.Debug("http response received", slog.Uint64("trace_id", h.session.TraceID),
			slog.Int("status_code", resp.StatusCode), slog.Int64("content_length", resp.ContentLength))
		h.stripHop(resp.Header)
		resp.Close = true
		return resp.Write(client)
	}
	return nil
}

type requestBody struct {
	io.ReadCloser
	mu       sync.Mutex
	trailer  http.Header
	position func() int64
	received func(int64)
}

// Read 在 net/http 读完分块正文并填充尾部字段后再次剔除代理凭据。
func (b *requestBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	start := b.position()
	n, err := b.ReadCloser.Read(p)
	b.record(start)
	if err == io.EOF {
		b.trailer.Del("Proxy-Authorization")
	}
	return n, err
}

// Close 关闭请求正文并记录关闭时消费的字节。
func (b *requestBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	start := b.position()
	err := b.ReadCloser.Close()
	b.record(start)
	return err
}

func (b *requestBody) record(start int64) {
	if b.received != nil {
		b.received(b.position() - start)
	}
}

// httpExchangeConn 等待 Transport 内已开始的 I/O 完成后再结束统计。
type httpExchangeConn struct {
	net.Conn
	client net.Conn
	io     sync.RWMutex
}

// Read 读取上游响应并与交换收尾同步。
func (c *httpExchangeConn) Read(p []byte) (int, error) {
	c.io.RLock()
	defer c.io.RUnlock()
	return c.Conn.Read(p)
}

// Write 写入上游请求并与交换收尾同步。
func (c *httpExchangeConn) Write(p []byte) (int, error) {
	c.io.RLock()
	defer c.io.RUnlock()
	return c.Conn.Write(p)
}

// Close 关闭上游连接，并唤醒等待请求正文的写循环。
func (c *httpExchangeConn) Close() error {
	_ = c.client.SetReadDeadline(time.Now())
	return c.Conn.Close()
}

func (c *httpExchangeConn) finish() {
	_ = c.Close()
	c.io.Lock()
	c.io.Unlock()
}

func (h *handshake) badGateway() error {
	_, err := io.WriteString(h.client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	return err
}

func (h *handshake) stripHop(header http.Header) {
	for _, value := range header.Values("Connection") {
		for token := range strings.SplitSeq(value, ",") {
			header.Del(strings.TrimSpace(token))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(key)
	}
}
