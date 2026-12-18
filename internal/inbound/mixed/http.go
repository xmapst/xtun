package mixed

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
)

func (h *handshake) http() error {
	req, err := http.ReadRequest(h.reader)
	if err != nil {
		return err
	}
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
	h.stripHop(req.Header)
	req.RequestURI = ""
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
