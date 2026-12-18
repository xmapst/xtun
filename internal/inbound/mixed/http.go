package mixed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
)

func (h *handshake) http() error {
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
	if req.Trailer != nil {
		req.Trailer.Del("Proxy-Authorization")
		req.Body = &requestBody{ReadCloser: req.Body, trailer: req.Trailer}
	}
	req.Close = true
	// 每个请求使用已建立的直连套接字，避免 Transport 重新拨号。
	h.session.Exchange = func(ctx context.Context, up net.Conn) error {
		tr := http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) { return up, nil }}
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
		return resp.Write(h.client)
	}
	return nil
}

type requestBody struct {
	io.ReadCloser
	trailer http.Header
}

// Read 在 net/http 读完分块正文并填充尾部字段后再次剔除代理凭据。
func (b *requestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.trailer.Del("Proxy-Authorization")
	}
	return n, err
}

func (h *handshake) badGateway() error {
	_, err := io.WriteString(h.client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
	return err
}

func (h *handshake) stripHop(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(token))
		}
	}
	for _, key := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(key)
	}
}
