package webui

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net"
	"net/http"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/config/store"
	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/router"
	"github.com/xmapst/xtun/internal/utility"
)

// 出口可以是未挂载 TC 的网卡，按需读取当前网络命名空间中的设备。
func (s *Server) interfaces(w http.ResponseWriter, _ *http.Request) {
	links, err := net.Interfaces()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, "无法读取系统网卡")
		return
	}
	type device struct {
		Name     string `json:"name"`
		Up       bool   `json:"up"`
		Running  bool   `json:"running"`
		Loopback bool   `json:"loopback,omitempty"`
	}
	devices := make([]device, 0, len(links))
	for _, link := range links {
		if !dialer.ValidInterfaceName(link.Name) {
			continue
		}
		devices = append(devices, device{
			Name: link.Name, Up: link.Flags&net.FlagUp != 0,
			Running: link.Flags&net.FlagRunning != 0, Loopback: link.Flags&net.FlagLoopback != 0,
		})
	}
	_ = json.MarshalWrite(w, devices)
}

func (s *Server) getConfig(w http.ResponseWriter, _ *http.Request) {
	_ = json.MarshalWrite(w, s.configs.Snapshot())
}

func (s *Server) traceRouting(w http.ResponseWriter, r *http.Request) {
	request, ok := s.readConfig[router.TraceRequest](w, r)
	if !ok {
		return
	}
	result, err := s.configs.Trace(request)
	if err != nil {
		s.configError(w, err)
		return
	}
	_ = json.MarshalWrite(w, result)
}

func (s *Server) saveConfig(w http.ResponseWriter, r *http.Request) {
	if change, ok := s.readConfig[config.Update](w, r); ok {
		saved, err := s.configs.Save(change)
		s.writeConfigResult(w, r.URL.Path, saved, err)
	}
}

func (s *Server) previewConfig(w http.ResponseWriter, r *http.Request) {
	draft, ok := s.readConfig[config.Update](w, r)
	if !ok {
		return
	}
	editor, err := s.configs.Preview(draft)
	if err != nil {
		s.configError(w, err)
		return
	}
	_ = json.MarshalWrite(w, editor)
}

func (s *Server) configError(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, store.ErrConflict) {
		status = http.StatusConflict
	}
	failure := struct {
		Error   string `json:"error"`
		Section string `json:"section,omitempty"`
	}{Error: err.Error()}
	var section *config.SectionError
	if errors.As(err, &section) {
		failure.Section = section.Section
	}
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, failure)
}

func (s *Server) readConfig[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var config *T
	if err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, utility.MaxConfigBytes), &config, json.RejectUnknownMembers(true)); err != nil || config == nil {
		s.jsonError(w, http.StatusBadRequest, "无效的配置请求")
		var zero T
		return zero, false
	}
	return *config, true
}

func (s *Server) writeConfigResult(w http.ResponseWriter, path string, saved store.Snapshot, err error) {
	var invalid *store.ValidationError
	switch {
	case err == nil:
		_ = json.MarshalWrite(w, saved)
	case errors.Is(err, store.ErrConflict), errors.As(err, &invalid):
		s.configError(w, err)
	case errors.Is(err, utility.ErrDurability):
		slog.Error("config directory sync failed", "path", path, "error", err)
		s.jsonError(w, http.StatusInternalServerError, "配置已应用，尚未确认写盘，请重新加载")
	default:
		slog.Error("config save failed", "path", path, "error", err)
		s.jsonError(w, http.StatusInternalServerError, "配置文件写入失败")
	}
}

func (s *Server) jsonError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, map[string]string{"error": message})
}
