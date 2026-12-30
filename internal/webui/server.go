// Package webui 提供配置管理、连接统计和日志查询界面。
package webui

import (
	"context"
	"embed"
	"encoding/json/v2"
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

	"github.com/xmapst/xtun/internal/config/settings"
	"github.com/xmapst/xtun/internal/network/control"
	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/router"
	"github.com/xmapst/xtun/internal/telemetry/monitor"
)

//go:embed static
var assets embed.FS

// Server 托管内嵌页面，并提供配置、连接、流量和日志的管理 API。
type Server struct {
	listener     net.Listener
	manager      *monitor.Manager
	mixedAddress string
	routes       *router.Store
	settings     *settings.Store
	network      atomic.Pointer[control.NetworkTopology]
}

// Address 返回实际监听的地址和端口。
func (s *Server) Address() netip.AddrPort { return s.listener.Addr().(*net.TCPAddr).AddrPort() }

// Close 关闭控制台监听器。
func (s *Server) Close() error { return s.listener.Close() }

// SetNetworkTopology 发布控制器成功应用的网卡和 TC 配置。
func (s *Server) SetNetworkTopology(topology control.NetworkTopology) {
	s.network.Store(&topology)
}

// CheckDestination 拒绝通过代理访问管理端口的回环地址、通配地址和监听地址。
func (s *Server) CheckDestination(network, address string) error {
	if network != "tcp4" && network != "tcp6" && network != "tcp" {
		return nil
	}
	listener := s.Address()
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || uint16(n) != listener.Port() {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return errors.New("禁止通过代理访问管理端口")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip == listener.Addr().Unmap() {
		return errors.New("禁止通过代理访问管理端口")
	}
	return nil
}

// Run 处理控制台请求，在 ctx 取消时关闭 HTTP 服务。
func (s *Server) Run(ctx context.Context) error {
	server := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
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
	mux.HandleFunc("GET /api/routing", s.routing)
	mux.HandleFunc("POST /api/routing/trace", s.traceRouting)
	mux.HandleFunc("PUT /api/routing", s.saveRules)
	mux.HandleFunc("POST /api/routing/preview", s.previewRules)
	mux.HandleFunc("POST /api/dns/preview", s.previewDNS)
	mux.HandleFunc("PUT /api/upstreams", s.saveUpstreams)
	mux.HandleFunc("PUT /api/dns", s.saveDNS)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.saveSettings)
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
	_ = json.MarshalWrite(w, s.manager.Snapshot(r.URL.Query().Get("history") == "1"))
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request) {
	_ = json.MarshalWrite(w, s.manager.Totals())
}

func (s *Server) topology(w http.ResponseWriter, r *http.Request) {
	type path struct {
		monitor.PathSnapshot
		Via []string `json:"via"`
	}
	via := map[string][]string{
		"mixed":       {"client", "mixed"},
		"mixed-proxy": {"client", "front-proxy", "mixed"},
		"tun":         {"client", "tc", "tun"},
	}
	snapshots := s.manager.Paths()
	paths := make([]path, 0, len(snapshots))
	for _, snapshot := range snapshots {
		stages := append(via[snapshot.Entry], snapshot.Outbound.Type)
		if snapshot.Outbound.Type != outbound.RejectType {
			stages = append(stages, "target")
		}
		paths = append(paths, path{PathSnapshot: snapshot, Via: stages})
	}
	_ = json.MarshalWrite(w, struct {
		MixedAddress string                   `json:"mixed_address"`
		Outbound     outbound.Info            `json:"outbound"`
		Network      *control.NetworkTopology `json:"network"`
		Paths        []path                   `json:"paths"`
	}{
		MixedAddress: s.mixedAddress, Outbound: s.routes.Fallback(),
		Network: s.network.Load(), Paths: paths,
	})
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
	_ = json.MarshalWrite(w, s.manager.Logs.Since(after))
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

// New 创建控制台监听器，并关联会话统计、路由配置和通用设置。
func New(addr string, manager *monitor.Manager, mixedAddress string, routes *router.Store, preferences *settings.Store) (*Server, error) {
	var sockets dialer.Dialer
	ln, err := sockets.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{listener: ln, manager: manager, mixedAddress: mixedAddress, routes: routes, settings: preferences}, nil
}
