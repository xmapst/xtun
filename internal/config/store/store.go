// Package store 管理完整配置的加载、校验、落盘和运行时发布。
package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/pires/go-proxyproto"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/router"
	"github.com/xmapst/xtun/internal/utility"
)

// ErrConflict 表示本页的配置已被其他请求修改。
var ErrConflict = errors.New("此项配置已被更新，请重新加载")

// ValidationError 表示无法应用提交的配置。
type ValidationError struct{ Err error }

func (e *ValidationError) Error() string { return e.Err.Error() }
func (e *ValidationError) Unwrap() error { return e.Err }

// 同一代的原始配置和运行时对象一起发布。发布后任何分区都不得原地修改。
type state struct {
	raw      config.RawConfig
	revision uint64
	policy   proxyproto.ConnPolicyFunc
	routes   *router.Router
}

// Store 只串行化配置写入。会话读取无需等待校验和磁盘同步。
type Store struct {
	path       string
	activeMark uint32
	compiler   router.Compiler
	mu         sync.Mutex
	current    atomic.Pointer[state]
}

// Open 从单份文档创建网关。编译器和透明入口共享启动时的防环路标记。
func Open(dir string, build func(mark uint32) router.Compiler) (*Store, error) {
	if dir == "" {
		return nil, errors.New("持久化数据目录不能为空")
	}
	path := filepath.Join(dir, "config.yaml")
	raw, err := utility.ReadYAML(path, config.Default())
	if err != nil {
		return nil, err
	}
	raw.Outbounds.Normalize()
	raw.DNS.Normalize()
	s := &Store{path: path, activeMark: raw.Settings.BypassMark, compiler: build(raw.Settings.BypassMark)}
	initial, err := s.compile(raw, nil)
	if err != nil {
		return nil, fmt.Errorf("加载 %q: %w", path, err)
	}
	s.current.Store(initial)
	return s, nil
}

func compilePolicy(settings config.Settings) (proxyproto.ConnPolicyFunc, error) {
	switch settings.Sniffer.Mode {
	case "auto", "rules", "off":
	default:
		return nil, errors.New("域名识别模式必须为 auto、rules 或 off")
	}
	if settings.Sniffer.TimeoutMS < 1 || settings.Sniffer.TimeoutMS > 3000 {
		return nil, errors.New("域名识别超时必须为 1 至 3000 毫秒")
	}
	switch settings.SessionLogMode {
	case "auto", "audit", "full":
	default:
		return nil, errors.New("会话日志模式必须为 auto、audit 或 full")
	}
	if settings.BypassMark == 0 {
		return nil, errors.New("防环路标记必须为 1 到 4294967295")
	}
	policy, err := proxyproto.PolicyFromRanges(settings.TrustedProxies, proxyproto.USE, proxyproto.REJECT)
	if err != nil {
		return nil, fmt.Errorf("可信前置代理范围无效: %w", err)
	}
	return policy, nil
}

func (s *Store) compile(raw config.RawConfig, prev *state) (*state, error) {
	next := &state{raw: raw, revision: raw.Revision()}
	var err error
	if prev == nil || prev.raw.Settings.Revision != raw.Settings.Revision {
		next.policy, err = compilePolicy(raw.Settings)
		if err != nil {
			return nil, &config.SectionError{Section: "settings", Err: err}
		}
	} else {
		next.policy = prev.policy
	}
	switch {
	case prev == nil || raw.Outbounds.Revision != prev.raw.Outbounds.Revision || raw.DNS.Revision != prev.raw.DNS.Revision:
		next.routes, err = s.compiler.Compile(raw.Outbounds, raw.Routing, raw.DNS)
	case raw.Routing.Revision != prev.raw.Routing.Revision:
		next.routes, err = prev.routes.WithRules(raw.Routing.Rules)
	default:
		next.routes = prev.routes
	}
	if err != nil {
		return nil, err
	}
	return next, nil
}

// Save 在同一把写锁下检查所有提交版本，整体验证并原子替换配置文件。
func (s *Store) Save(change config.Update) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.current.Load()
	raw := prev.raw
	if change == (config.Update{}) {
		return Snapshot{}, &ValidationError{Err: errors.New("请提交需要更新的分区")}
	}
	if v := change.Settings; v != nil {
		if v.Revision != raw.Settings.Revision {
			return Snapshot{}, &config.SectionError{Section: "settings", Err: ErrConflict}
		}
		raw.Settings = v.Clone()
		if raw.Settings.Sniffer == (config.Sniffer{}) {
			raw.Settings.Sniffer = config.Default().Settings.Sniffer
		}
		raw.Settings.Revision++
	}
	if v := change.Outbounds; v != nil {
		if v.Revision != raw.Outbounds.Revision {
			return Snapshot{}, &config.SectionError{Section: "outbounds", Err: ErrConflict}
		}
		raw.Outbounds = mergeOutbounds(raw.Outbounds, *v)
		raw.Outbounds.Revision++
	}
	if v := change.Routing; v != nil {
		if v.Revision != raw.Routing.Revision {
			return Snapshot{}, &config.SectionError{Section: "routing", Err: ErrConflict}
		}
		raw.Routing = *v
		raw.Routing.Revision++
	}
	if v := change.DNS; v != nil {
		if v.Revision != raw.DNS.Revision {
			return Snapshot{}, &config.SectionError{Section: "dns", Err: ErrConflict}
		}
		raw.DNS = v.Clone()
		raw.DNS.Revision++
		raw.DNS.Normalize()
	}
	next, err := s.compile(raw, prev)
	if err != nil {
		return Snapshot{}, &ValidationError{Err: err}
	}
	// 若 rename 已成功但目录同步失败，内存仍需跟随磁盘上的新版本。
	committed, err := utility.WriteYAML(s.path, raw)
	if committed {
		s.current.Store(next)
	}
	if errors.Is(err, utility.ErrTooLarge) {
		return Snapshot{}, &ValidationError{Err: err}
	}
	if err != nil {
		return Snapshot{}, err
	}
	return next.snapshot(s.activeMark), nil
}

// mergeOutbounds 使预览、试算和提交共用相同的凭据保留规则。
func mergeOutbounds(saved, draft config.Outbounds) config.Outbounds {
	urls := make(map[string]string, len(saved.Items))
	for _, item := range saved.Items {
		urls[item.Name] = item.URL
	}
	next := draft.Clone()
	for i := range next.Items {
		item := &next.Items[i]
		if item.Type != outbound.DirectType && item.URL == "" {
			item.URL = urls[item.Name]
		}
	}
	next.Normalize()
	return next
}
