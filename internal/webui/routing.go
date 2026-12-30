package webui

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"

	"github.com/xmapst/xtun/internal/config/storage"
	"github.com/xmapst/xtun/internal/proxy/router"
)

func (s *Server) routing(w http.ResponseWriter, _ *http.Request) {
	_ = json.MarshalWrite(w, s.routes.Snapshot())
}

func (s *Server) traceRouting(w http.ResponseWriter, r *http.Request) {
	request, ok := s.readConfig[router.TraceRequest](w, r)
	if !ok {
		return
	}
	result, err := s.routes.Trace(request)
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = json.MarshalWrite(w, result)
}

func (s *Server) saveRules(w http.ResponseWriter, r *http.Request) {
	if config, ok := s.readConfig[router.RulesConfig](w, r); ok {
		saved, err := s.routes.SaveRules(config)
		s.writeRoutingResult(w, r.URL.Path, saved, err)
	}
}

func (s *Server) previewRules(w http.ResponseWriter, r *http.Request) {
	if config, ok := s.readConfig[router.RulesConfig](w, r); ok {
		editor, err := s.routes.PreviewRules(config.Rules)
		s.writeRuleEditor(w, editor, err)
	}
}

func (s *Server) previewDNS(w http.ResponseWriter, r *http.Request) {
	if config, ok := s.readConfig[router.DNSConfig](w, r); ok {
		editor, err := s.routes.PreviewDNSRules(config)
		s.writeRuleEditor(w, editor, err)
	}
}

func (s *Server) writeRuleEditor(w http.ResponseWriter, editor router.RuleEditor, err error) {
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = json.MarshalWrite(w, editor)
}

func (s *Server) saveUpstreams(w http.ResponseWriter, r *http.Request) {
	if config, ok := s.readConfig[router.UpstreamsConfig](w, r); ok {
		saved, err := s.routes.SaveUpstreams(config)
		s.writeRoutingResult(w, r.URL.Path, saved, err)
	}
}

func (s *Server) saveDNS(w http.ResponseWriter, r *http.Request) {
	if config, ok := s.readConfig[router.DNSConfig](w, r); ok {
		saved, err := s.routes.SaveDNS(config)
		s.writeRoutingResult(w, r.URL.Path, saved, err)
	}
}

func (s *Server) readConfig[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var config *T
	if err := storage.DecodeJSON(http.MaxBytesReader(w, r.Body, storage.MaxJSONBytes), &config); err != nil || config == nil {
		s.jsonError(w, http.StatusBadRequest, "无效的配置请求")
		var zero T
		return zero, false
	}
	return *config, true
}

func (s *Server) writeRoutingResult(w http.ResponseWriter, path string, saved router.Snapshot, err error) {
	var invalid *router.ValidationError
	switch {
	case err == nil:
		_ = json.MarshalWrite(w, saved)
	case errors.Is(err, router.ErrConflict):
		s.jsonError(w, http.StatusConflict, err.Error())
	case errors.As(err, &invalid):
		s.jsonError(w, http.StatusBadRequest, invalid.Error())
	case errors.Is(err, storage.ErrDurability):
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
