// Package webui 提供内嵌的连接管理和日志控制台。
package webui

import (
	"context"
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
	"sync/atomic"
	"time"

	"github.com/xmapst/xtun/internal/control"
	"github.com/xmapst/xtun/internal/monitor"
)

//go:embed static
var assets embed.FS

// Server 提供连接管理、流量统计和日志查询接口，并托管内嵌页面。
type Server struct {
	listener     net.Listener
	manager      *monitor.Manager
	mixedAddress string
	network      atomic.Pointer[control.NetworkTopology]
}

// New 监听指定管理地址并记录 Mixed 的实际监听地址。
func New(addr string, manager *monitor.Manager, mixedAddress string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{listener: ln, manager: manager, mixedAddress: mixedAddress}, nil
}

// Address 返回实际监听的地址和端口。
func (s *Server) Address() netip.AddrPort { return s.listener.Addr().(*net.TCPAddr).AddrPort() }

// Close 关闭控制台监听器。
func (s *Server) Close() error { return s.listener.Close() }

// SetNetworkTopology 发布控制器成功应用的网卡和 TC 配置。
func (s *Server) SetNetworkTopology(topology control.NetworkTopology) {
	s.network.Store(&topology)
}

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
	slog.Info("webui started", slog.String("address", s.Address().String()))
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
	mux.HandleFunc("GET /api/topology", s.topology)
	mux.HandleFunc("DELETE /api/connections", s.disconnect)
	mux.HandleFunc("DELETE /api/connections/{id}", s.disconnect)
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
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
	_ = json.NewEncoder(w).Encode(s.manager.Totals())
}

func (s *Server) topology(w http.ResponseWriter, r *http.Request) {
	type path struct {
		monitor.PathSnapshot
		Via []string `json:"via"`
	}
	via := map[string][]string{
		"mixed":       {"client", "mixed", "direct", "target"},
		"mixed-proxy": {"client", "front-proxy", "mixed", "direct", "target"},
		"tun":         {"client", "tc", "tun", "direct", "target"},
	}
	snapshots := s.manager.Paths()
	paths := make([]path, 0, len(snapshots))
	for _, snapshot := range snapshots {
		paths = append(paths, path{PathSnapshot: snapshot, Via: via[snapshot.ID]})
	}
	_ = json.NewEncoder(w).Encode(struct {
		MixedAddress string                   `json:"mixed_address"`
		Network      *control.NetworkTopology `json:"network"`
		Paths        []path                   `json:"paths"`
	}{MixedAddress: s.mixedAddress, Network: s.network.Load(), Paths: paths})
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
