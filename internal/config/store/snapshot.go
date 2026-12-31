package store

import (
	"net/url"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/proxy/router"
)

// Snapshot 是管理端读取的一致视图，仅含可公开的字段和派生数据。
type Snapshot struct {
	Revision  uint64            `json:"revision"`
	Settings  SettingsSnapshot  `json:"settings"`
	Outbounds OutboundsSnapshot `json:"outbounds"`
	Routing   RoutingSnapshot   `json:"routing"`
	DNS       DNSSnapshot       `json:"dns"`
}

type SettingsSnapshot struct {
	config.Settings
	ActiveBypassMark uint32 `json:"active_bypass_mark"`
}

type RoutingSnapshot struct {
	config.Routing
	Editor router.RuleEditor `json:"editor"`
}

type DNSSnapshot struct {
	config.DNS
	Editor router.RuleEditor `json:"editor"`
}

// OutboundsSnapshot 显式列出可读字段，避免嵌入包含凭据的出站配置。
type OutboundsSnapshot struct {
	Revision uint64                `json:"revision"`
	Direct   config.Direct         `json:"direct"`
	Items    []OutboundView        `json:"items"`
	Pools    []config.OutboundPool `json:"pools"`
}

type OutboundView struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Address        string `json:"address,omitempty"`
	Interface      string `json:"interface,omitempty"`
	HasCredentials bool   `json:"has_credentials"`
}

// Snapshot 按需生成深拷贝，避免可视化编辑器或调用方修改已发布的状态。
func (s *Store) Snapshot() Snapshot { return s.current.Load().snapshot(s.activeMark) }

func (st *state) snapshot(mark uint32) Snapshot {
	raw := st.raw
	routing, dns := st.routes.Editors()
	out := raw.Outbounds
	items := make([]OutboundView, len(out.Items))
	for i, item := range out.Items {
		view := OutboundView{Name: item.Name, Type: item.Type, Interface: item.Interface}
		if item.URL != "" {
			// 仅投影已校验 URL 的协议和主机，不输出 userinfo。
			if u, err := url.Parse(item.URL); err == nil {
				view.Type = u.Scheme
				view.Address = u.Scheme + "://" + u.Host
				view.HasCredentials = u.User != nil
			}
		}
		items[i] = view
	}
	return Snapshot{
		Revision:  st.revision,
		Settings:  SettingsSnapshot{Settings: raw.Settings.Clone(), ActiveBypassMark: mark},
		Outbounds: OutboundsSnapshot{Revision: out.Revision, Direct: out.Direct, Items: items, Pools: out.ClonePools()},
		Routing:   RoutingSnapshot{Routing: raw.Routing, Editor: routing},
		DNS:       DNSSnapshot{DNS: raw.DNS.Clone(), Editor: dns},
	}
}
