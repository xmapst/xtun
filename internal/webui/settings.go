package webui

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"

	"github.com/xmapst/xtun/internal/config/settings"
	"github.com/xmapst/xtun/internal/config/storage"
)

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	_ = json.MarshalWrite(w, s.settings.Snapshot())
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	config, ok := s.readConfig[settings.Config](w, r)
	if !ok {
		return
	}
	saved, err := s.settings.Save(config)
	var invalid *settings.ValidationError
	switch {
	case err == nil:
		_ = json.MarshalWrite(w, saved)
	case errors.Is(err, settings.ErrConflict):
		s.jsonError(w, http.StatusConflict, err.Error())
	case errors.As(err, &invalid):
		s.jsonError(w, http.StatusBadRequest, invalid.Error())
	case errors.Is(err, storage.ErrDurability):
		slog.Error("settings directory sync failed", "error", err)
		s.jsonError(w, http.StatusInternalServerError, "设置已更新，尚未确认写盘，请重新加载")
	default:
		slog.Error("settings save failed", "error", err)
		s.jsonError(w, http.StatusInternalServerError, "设置文件写入失败")
	}
}
