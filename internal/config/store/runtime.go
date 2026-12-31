package store

import (
	"errors"

	"github.com/pires/go-proxyproto"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/router"
)

// BypassMark 返回当前进程生效的防环路标记。
func (s *Store) BypassMark() uint32 { return s.activeMark }

// SessionLogMode 读取最新的日志模式，无需创建管理端快照。
func (s *Store) SessionLogMode() string { return s.current.Load().raw.Settings.SessionLogMode }

// ProxyPolicy 使用当前版本的可信前置代理范围。
func (s *Store) ProxyPolicy(opts proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
	return s.current.Load().policy(opts)
}

// Fallback 返回当前生效的兜底出站。
func (s *Store) Fallback() outbound.Info { return s.current.Load().routes.Fallback() }

// Select 用同一版本的规则和 DNS 选择出站。
func (s *Store) Select(network string, meta inbound.Metadata) router.Decision {
	st := s.current.Load()
	selected := st.routes.Select(network, meta)
	selected.Revision = st.revision
	return selected
}

// SessionRoutes 固定新会话的识别设置和路由。预读期间发布的更改只影响之后的会话。
func (s *Store) SessionRoutes() router.SessionRoutes {
	st := s.current.Load()
	return router.SessionRoutes{Router: st.routes, Revision: st.revision, Sniffer: st.raw.Settings.Sniffer}
}

// draftRouter 为未保存的出站构建独立的预览环境。规则和 DNS 分开预览，
// 允许用户先修正一个分区，再处理另一个分区中的过期引用。
func (s *Store) draftRouter(st *state, draft *config.Outbounds) (*router.Router, error) {
	if draft == nil {
		return st.routes, nil
	}
	if draft.Revision != st.raw.Outbounds.Revision {
		return nil, &config.SectionError{Section: "outbounds", Err: ErrConflict}
	}
	defaults := config.Default()
	return s.compiler.Compile(mergeOutbounds(st.raw.Outbounds, *draft), defaults.Routing, defaults.DNS)
}

// Trace 使用同一版本的规则和出站试算，不拨号或推进出站池轮询位置。
func (s *Store) Trace(req router.TraceRequest) (router.TraceResult, error) {
	st := s.current.Load()
	if req.Outbounds != nil && req.Draft == nil {
		return router.TraceResult{}, errors.New("试算草稿出站时需要提供规则草稿")
	}
	routes, err := s.draftRouter(st, req.Outbounds)
	if err != nil {
		return router.TraceResult{}, err
	}
	result, err := routes.Trace(req)
	if err == nil {
		result.Revision = st.revision
	}
	return result, err
}

// Preview 预览路由或 DNS 编辑器的草稿，不写入持久化配置。
func (s *Store) Preview(draft config.Update) (router.RuleEditor, error) {
	if draft.Settings != nil || (draft.Routing == nil) == (draft.DNS == nil) {
		return router.RuleEditor{}, errors.New("请选择路由或 DNS 规则进行预览")
	}
	routes, err := s.draftRouter(s.current.Load(), draft.Outbounds)
	if err != nil {
		return router.RuleEditor{}, err
	}
	if draft.Routing != nil {
		return routes.PreviewRules(draft.Routing.Rules)
	}
	resolver := draft.DNS.Clone()
	resolver.Normalize()
	return routes.PreviewDNSRules(resolver)
}
