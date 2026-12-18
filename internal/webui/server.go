// Package webui 提供内嵌的连接管理和日志控制台。
package webui

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/xmapst/xtun/internal/monitor"
)

//go:embed static
var assets embed.FS

// Server 提供连接管理、流量统计和日志查询接口，并托管内嵌页面。
type Server struct {
	listener net.Listener
	manager  *monitor.Manager
	secret   string
}

// New 监听指定地址。非回环地址必须设置访问密钥。
func New(addr, secret string, manager *monitor.Manager) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{listener: ln, manager: manager, secret: secret}
	if !s.Address().Addr().IsLoopback() && secret == "" {
		_ = s.Close()
		return nil, errors.New("WebUI 非回环监听须设置 XTUN_WEBUI_SECRET")
	}
	return s, nil
}

// Address 返回实际监听的地址和端口。
func (s *Server) Address() netip.AddrPort { return s.listener.Addr().(*net.TCPAddr).AddrPort() }

// Close 关闭控制台监听器。
func (s *Server) Close() error { return s.listener.Close() }

// CheckDestination 阻止代理客户端通过直连套接字访问本机控制台。
func (s *Server) CheckDestination(network, address string) error {
	if network != "tcp4" && network != "tcp6" && network != "tcp" {
		return nil
	}
	listener := s.Address()
	dst, err := netip.ParseAddrPort(address)
	if err != nil || dst.Port() != listener.Port() {
		return nil
	}
	ip := dst.Addr().Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip == listener.Addr().Unmap() {
		return errors.New("禁止通过代理访问管理端口")
	}
	return nil
}

// Run 处理控制台请求，在 ctx 取消时关闭 HTTP 服务。
func (s *Server) Run(ctx context.Context) error {
	server := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	slog.Info("webui started", slog.String("address", s.Address().String()), slog.Bool("authentication", s.secret != ""))
	err := server.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) handler() http.Handler {
	root, _ := fs.Sub(assets, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(root))
	mux.HandleFunc("GET /api/connections", s.connections)
	mux.HandleFunc("GET /api/logs", s.logs)
	mux.HandleFunc("GET /api/traffic", s.traffic)
	mux.HandleFunc("DELETE /api/connections", s.disconnect)
	mux.HandleFunc("DELETE /api/connections/{id}", s.disconnect)
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		if s.secret == "" {
			host, _, err := net.SplitHostPort(r.Host)
			ip, _ := netip.ParseAddr(host)
			if err != nil || (host != "localhost" && !ip.IsLoopback()) {
				http.Error(w, "invalid host", http.StatusForbidden)
				return
			}
		} else {
			_, provided, ok := r.BasicAuth()
			if !ok {
				provided, ok = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			}
			if !ok || subtle.ConstantTimeCompare([]byte(provided), []byte(s.secret)) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="xtun"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
		}
		protected.ServeHTTP(w, r)
	})
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(s.manager.Snapshot(r.URL.Query().Get("history") == "1"))
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request) {
	up, down := s.manager.Totals()
	_ = json.NewEncoder(w).Encode(map[string]int64{"upload": up, "download": down})
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	var after uint64
	if arg := r.URL.Query().Get("after"); arg != "" {
		n, err := strconv.ParseUint(arg, 10, 64)
		if err != nil {
			http.Error(w, "invalid cursor", 400)
			return
		}
		after = n
	}
	_ = json.NewEncoder(w).Encode(s.manager.Logs.Since(after))
}

func (s *Server) disconnect(w http.ResponseWriter, r *http.Request) {
	var id uint64
	if raw := r.PathValue("id"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || n == 0 {
			http.Error(w, "invalid session", 400)
			return
		}
		id = n
	}
	count := s.manager.Disconnect(id)
	if id != 0 && count == 0 {
		http.Error(w, "session not found", 404)
		return
	}
	slog.Info("webui disconnect requested", slog.Uint64("trace_id", id), slog.Int("count", count))
	_, _ = fmt.Fprintf(w, `{"closed":%d}`, count)
}
