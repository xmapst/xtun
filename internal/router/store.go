package router

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xmapst/xtun/internal/dns"
	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/outbound/direct"
	"github.com/xmapst/xtun/internal/outbound/reject"
	"github.com/xmapst/xtun/internal/storage"
)

// ErrConflict 表示提交的配置文件版本已经过期。
var ErrConflict = errors.New("此项配置已被更新，请重新加载")

// ValidationError 表示提交的配置不能编译。
type ValidationError struct{ Err error }

// Error 返回配置校验错误的说明。
func (e *ValidationError) Error() string { return e.Err.Error() }

// Unwrap 返回原始校验错误。
func (e *ValidationError) Unwrap() error { return e.Err }

// Upstream 定义一个具名的上游代理及其完整 URL。
type Upstream struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// RulesConfig 保存规则顺序及 routes.json 的版本。
type RulesConfig struct {
	Revision uint64 `json:"revision"`
	Rules    []Rule `json:"rules"`
}

// UpstreamsConfig 中同名上游的空 URL 表示保留原 URL。
type UpstreamsConfig struct {
	Revision  uint64     `json:"revision"`
	Upstreams []Upstream `json:"upstreams"`
}

type configuration struct {
	rules     RulesConfig
	upstreams UpstreamsConfig
	dns       DNSConfig
}

const (
	routesFile    = "routes.json"
	upstreamsFile = "upstreams.json"
	dnsFile       = "dns.json"
)

// UpstreamView 描述上游地址及是否配置了凭据。
type UpstreamView struct {
	Name           string `json:"name"`
	Address        string `json:"address"`
	HasCredentials bool   `json:"has_credentials"`
}

// Snapshot 是脱敏的配置快照。Revision 是三个配置文件版本之和，供会话记录使用。
type Snapshot struct {
	Revision          uint64         `json:"revision"`
	RulesRevision     uint64         `json:"rules_revision"`
	UpstreamsRevision uint64         `json:"upstreams_revision"`
	Upstreams         []UpstreamView `json:"upstreams"`
	Rules             []Rule         `json:"rules"`
	DNS               DNSConfig      `json:"dns"`
}

type state struct {
	config  configuration
	view    Snapshot
	router  *Router
	nodeDNS *dns.Pool
}

// Store 持久化路由配置，并为新会话发布完整的只读配置。
type Store struct {
	dir         string
	newUpstream func(*url.URL, outbound.Dialer) (outbound.Outbound, error)
	dialer      *net.Dialer
	mu          sync.Mutex
	current     atomic.Pointer[state]
}

// Select 为会话选择出站，并记录当前生效的配置版本。
func (s *Store) Select(network string, meta inbound.Metadata) Decision {
	current := s.current.Load()
	selected := current.router.Select(network, meta)
	selected.Revision = current.view.Revision
	return selected
}

// Snapshot 返回可供管理端读取的配置副本。
func (s *Store) Snapshot() Snapshot {
	view := s.current.Load().view
	view.Upstreams = slices.Clone(view.Upstreams)
	view.Rules = slices.Clone(view.Rules)
	view.DNS = view.DNS.clone()
	return view
}

// SaveRules 替换有序规则，并检查规则引用的出站。
func (s *Store) SaveRules(rules RulesConfig) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	config := s.current.Load().config
	if rules.Revision != config.rules.Revision {
		return Snapshot{}, ErrConflict
	}
	rules.Revision++
	rules.Rules = append([]Rule{}, rules.Rules...)
	config.rules = rules
	return s.save(config, routesFile)
}

// SaveUpstreams 替换具名上游，并检查现有规则是否仍有效。
func (s *Store) SaveUpstreams(upstreams UpstreamsConfig) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	config := s.current.Load().config
	if upstreams.Revision != config.upstreams.Revision {
		return Snapshot{}, ErrConflict
	}
	upstreams.Revision++
	upstreams.Upstreams = append([]Upstream{}, upstreams.Upstreams...)
	oldURLs := make(map[string]string, len(config.upstreams.Upstreams))
	for _, item := range config.upstreams.Upstreams {
		oldURLs[item.Name] = item.URL
	}
	names := make(map[string]bool, len(upstreams.Upstreams))
	for i := range upstreams.Upstreams {
		item := &upstreams.Upstreams[i]
		names[item.Name] = true
		if item.URL == "" {
			item.URL = oldURLs[item.Name]
		}
	}
	for i, rule := range config.rules.Rules {
		if rule.Outbound != direct.Name && rule.Outbound != reject.Name && !names[rule.Outbound] {
			return Snapshot{}, &ValidationError{Err: fmt.Errorf("上游 %q 正被规则 %d 使用，请先修改并保存路由规则", rule.Outbound, i+1)}
		}
	}
	config.upstreams = upstreams
	return s.save(config, upstreamsFile)
}

// SaveDNS 保存 DNS 池及查询规则，并为新会话发布解析器。
func (s *Store) SaveDNS(dns DNSConfig) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	config := s.current.Load().config
	if dns.Revision != config.dns.Revision {
		return Snapshot{}, ErrConflict
	}
	dns.Revision++
	config.dns = dns.clone()
	return s.save(config, dnsFile)
}

// save 在持有 mu 时校验完整配置，只写变更的文件，再发布新的路由。
func (s *Store) save(config configuration, filename string) (Snapshot, error) {
	next, err := s.compile(config)
	if err != nil {
		return Snapshot{}, &ValidationError{Err: err}
	}
	var document any
	switch filename {
	case routesFile:
		document = next.config.rules
	case upstreamsFile:
		document = next.config.upstreams
	case dnsFile:
		document = next.config.dns
	default:
		return Snapshot{}, fmt.Errorf("未知配置文件 %q", filename)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return Snapshot{}, err
	}
	if len(raw)+1 > storage.MaxJSONBytes {
		return Snapshot{}, &ValidationError{Err: errors.New("配置文件过大")}
	}
	committed, err := storage.Replace(filepath.Join(s.dir, filename), append(raw, '\n'))
	if committed {
		s.current.Store(next)
	}
	if err != nil {
		return Snapshot{}, err
	}
	return s.Snapshot(), nil
}

func (s *Store) compile(config configuration) (*state, error) {
	normalDNS, nodeDNS, err := s.compileDNS(&config.dns)
	if err != nil {
		return nil, err
	}
	egress := map[string]outbound.Outbound{
		direct.Name: direct.New(normalDNS.Dialer()),
		reject.Name: reject.New(),
	}
	proxyDialer := nodeDNS.Dialer()
	view := Snapshot{
		Revision:      config.rules.Revision + config.upstreams.Revision + config.dns.Revision,
		RulesRevision: config.rules.Revision, UpstreamsRevision: config.upstreams.Revision, DNS: config.dns,
		Upstreams: make([]UpstreamView, 0, len(config.upstreams.Upstreams)), Rules: append([]Rule{}, config.rules.Rules...),
	}
	for i, item := range config.upstreams.Upstreams {
		if !validName(item.Name) || item.Name == direct.Type || item.Name == reject.Type || item.Name == dnsType {
			return nil, fmt.Errorf("上游 %d 的名称无效，不能使用保留名称 %s、%s 或 %s", i+1, direct.Type, reject.Type, dnsType)
		}
		if _, ok := egress[item.Name]; ok {
			return nil, fmt.Errorf("上游 %q 重复", item.Name)
		}
		u, err := url.Parse(item.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "socks5") {
			return nil, fmt.Errorf("上游 %q 需要 HTTP 或 SOCKS5 URL", item.Name)
		}
		proxy, err := s.newUpstream(u, proxyDialer)
		if err != nil {
			return nil, fmt.Errorf("上游 %q: %w", item.Name, err)
		}
		egress[item.Name] = proxy
		view.Upstreams = append(view.Upstreams, UpstreamView{
			Name: item.Name, Address: u.Scheme + "://" + u.Host, HasCredentials: u.User != nil,
		})
	}
	for i, rule := range config.rules.Rules {
		if rule.Outbound != direct.Name && rule.Outbound != reject.Name && !validName(rule.Outbound) {
			return nil, fmt.Errorf("rule-%d: 无效的出站名称", i+1)
		}
	}
	routes, err := New(egress, direct.Name, config.rules.Rules)
	if err != nil {
		return nil, err
	}
	routes.dns = Decision{DNS: normalDNS, Info: outbound.Info{Name: dnsName, Type: dnsType}, RuleID: "dns-hijack"}
	return &state{config: config, view: view, router: routes, nodeDNS: nodeDNS}, nil
}

// Open 从持久化目录读取路由、上游和 DNS 配置，缺失的文件使用默认值。
func Open(dir string, dialer *net.Dialer, newUpstream func(*url.URL, outbound.Dialer) (outbound.Outbound, error)) (*Store, error) {
	if dir == "" {
		return nil, errors.New("持久化数据目录不能为空")
	}
	rules, err := readConfig(dir, routesFile, RulesConfig{})
	if err != nil {
		return nil, err
	}
	upstreams, err := readConfig(dir, upstreamsFile, UpstreamsConfig{})
	if err != nil {
		return nil, err
	}
	dns, err := readConfig(dir, dnsFile, defaultDNS())
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, dialer: dialer, newUpstream: newUpstream}
	current, err := s.compile(configuration{rules: rules, upstreams: upstreams, dns: dns})
	if err != nil {
		return nil, fmt.Errorf("加载路由配置: %w", err)
	}
	s.current.Store(current)
	return s, nil
}

func readConfig[T any](dir, name string, defaults T) (T, error) {
	var value *T
	path := filepath.Join(dir, name)
	if err := storage.ReadJSON(path, &value); errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	} else if err != nil {
		return defaults, fmt.Errorf("读取 %q: %w", path, err)
	}
	if value == nil {
		return defaults, fmt.Errorf("%q 缺少配置对象", path)
	}
	return *value, nil
}

func validName(name string) bool {
	return len(name) > 0 && len(name) <= 48 && !strings.ContainsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
}
