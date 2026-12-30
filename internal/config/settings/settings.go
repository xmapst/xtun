// Package settings 管理网关的通用设置。
package settings

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/pires/go-proxyproto"

	"github.com/xmapst/xtun/internal/config/storage"
)

// ErrConflict 表示提交的设置版本已经过期。
var ErrConflict = errors.New("设置已被更新，请重新加载")

// ValidationError 表示设置无法应用。
type ValidationError struct{ Err error }

// Error 返回设置无法应用的原因。
func (e *ValidationError) Error() string { return e.Err.Error() }

// Unwrap 返回原始校验错误。
func (e *ValidationError) Unwrap() error { return e.Err }

// Config 是写入 settings.json 的设置。
type Config struct {
	Revision       uint64   `json:"revision"`
	BypassMark     uint32   `json:"bypass_mark"`
	TrustedProxies []string `json:"trusted_proxies"`
}

// Snapshot 包含已保存设置和本进程正在使用的透明入口设置。
type Snapshot struct {
	Config
	ActiveBypassMark uint32 `json:"active_bypass_mark"`
}

type state struct {
	config Config
	policy proxyproto.ConnPolicyFunc
}

// Store 保存版本化设置，并为 Mixed 握手提供当前信任策略。
type Store struct {
	path    string
	active  *state
	mu      sync.Mutex
	current atomic.Pointer[state]
}

// BypassMark 返回本次进程使用的防环路标记。
func (s *Store) BypassMark() uint32 { return s.active.config.BypassMark }

// Snapshot 返回可供管理端读取的设置副本。
func (s *Store) Snapshot() Snapshot {
	config := s.current.Load().config
	config.TrustedProxies = slices.Clone(config.TrustedProxies)
	return Snapshot{Config: config, ActiveBypassMark: s.BypassMark()}
}

// ProxyPolicy 使用最新发布的信任范围判断 PROXY 头来源。
func (s *Store) ProxyPolicy(options proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
	return s.current.Load().policy(options)
}

// Save 持久化设置并向新连接发布可信前置代理策略。
func (s *Store) Save(config Config) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.current.Load().config
	if current.Revision != config.Revision {
		return Snapshot{}, ErrConflict
	}
	config.Revision++
	next, err := config.compile()
	if err != nil {
		return Snapshot{}, err
	}
	raw, err := json.Marshal(next.config)
	if err != nil {
		return Snapshot{}, err
	}
	if len(raw)+1 > storage.MaxJSONBytes {
		return Snapshot{}, &ValidationError{Err: errors.New("设置文件过大")}
	}
	committed, err := storage.Replace(s.path, append(raw, '\n'))
	if committed {
		s.current.Store(next)
	}
	return s.Snapshot(), err
}

func (config Config) compile() (*state, error) {
	if config.BypassMark == 0 {
		return nil, &ValidationError{Err: errors.New("防环路标记必须为 1 到 4294967295")}
	}
	policy, err := proxyproto.PolicyFromRanges(config.TrustedProxies, proxyproto.USE, proxyproto.REJECT)
	if err != nil {
		return nil, &ValidationError{Err: fmt.Errorf("可信前置代理范围无效: %w", err)}
	}
	config.TrustedProxies = append([]string{}, config.TrustedProxies...)
	return &state{config: config, policy: policy}, nil
}

// Open 加载已保存的设置，并确定本次进程使用的防环路标记。
func Open(path string) (*Store, error) {
	var saved *struct {
		Config
		// LegacyDirectCIDRs 兼容旧设置文件，仅在读取时接收该字段。
		LegacyDirectCIDRs jsontext.Value `json:"direct_cidrs"`
	}
	var config Config
	if err := storage.ReadJSON(path, &saved); errors.Is(err, os.ErrNotExist) {
		config = Config{BypassMark: 0x100, TrustedProxies: []string{
			"::1/128", "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		}}
	} else if err != nil {
		return nil, err
	} else if saved == nil {
		return nil, errors.New("缺少设置对象")
	} else {
		config = saved.Config
	}
	current, err := config.compile()
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, active: current}
	s.current.Store(current)
	return s, nil
}
