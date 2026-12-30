package router

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	wire "github.com/miekg/dns"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/network/dns"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// DNSConfig 保存自定义解析池、Hosts 绑定和包含兜底目标的查询规则文本。
type DNSConfig struct {
	Revision uint64    `json:"revision"`
	Pools    []DNSPool `json:"pools"`
	Hosts    []DNSHost `json:"hosts"`
	Rules    string    `json:"rules"`
}

// DNSHost 将域名绑定到地址列表或重定向目标。
type DNSHost struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Target    string   `json:"target,omitempty"`
}

// DNSPool 定义一组可由查询规则选取的上游服务器。
type DNSPool struct {
	Name      string       `json:"name"`
	Servers   []string     `json:"servers"`
	Strategy  dns.Strategy `json:"strategy"`
	CacheSize int          `json:"cache_size"`
}

const (
	dnsName      = "DNS"
	dnsType      = "dns"
	dnsPoolLimit = 18
	dnsRuleLimit = 128
)

func (c DNSConfig) clone() DNSConfig {
	c.Pools = slices.Clone(c.Pools)
	for i := range c.Pools {
		c.Pools[i].Servers = slices.Clone(c.Pools[i].Servers)
	}
	c.Hosts = slices.Clone(c.Hosts)
	for i := range c.Hosts {
		c.Hosts[i].Addresses = slices.Clone(c.Hosts[i].Addresses)
	}
	return c
}

func (s *Store) compileDNS(config *DNSConfig) (*dns.Pool, RuleEditor, error) {
	current := s.current.Load()
	if current != nil && current.config.dns.Revision == config.Revision {
		return current.router.dns.DNS, current.view.DNSEditor, nil
	}
	return config.compile(s.dialer)
}

func (c *DNSConfig) compile(sockets *dialer.Dialer) (*dns.Pool, RuleEditor, error) {
	*c = c.clone()
	if len(c.Pools) > dnsPoolLimit {
		return nil, RuleEditor{}, fmt.Errorf("最多配置 %d 个 DNS 池", dnsPoolLimit)
	}
	pools := make(map[string]*dns.Pool, len(c.Pools)+1)
	pools[outbound.DirectName] = dns.NewSystemPool(sockets)
	for i := range c.Pools {
		config := &c.Pools[i]
		if !validName(config.Name) {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %d: 需要有效的名称", i+1)
		}
		if config.Name == outbound.DirectType {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %d: 不能使用保留名称 %q", i+1, config.Name)
		}
		if pools[config.Name] != nil {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %q 重复", config.Name)
		}
		pool, err := config.pool(sockets)
		if err != nil {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %q: %w", config.Name, err)
		}
		pools[config.Name] = pool
	}
	hosts, err := c.compileHosts()
	if err != nil {
		return nil, RuleEditor{}, err
	}
	return c.compileRules(pools, hosts)
}

func (c DNSConfig) compileRules(pools map[string]*dns.Pool, hosts dns.HostTable) (*dns.Pool, RuleEditor, error) {
	p := routingParser{source: c.Rules, line: 1}
	var routes []dns.Route
	var editor RuleEditor
	for {
		p.whitespace(true)
		if p.offset == len(p.source) {
			break
		}
		start, pos := p.offset, p.position()
		negated := p.take("!")
		p.whitespace(false)
		kind := p.name()
		p.whitespace(false)
		if kind == "fallback" && !negated {
			if editor.Fallback != "" {
				return nil, RuleEditor{}, pos.errorf("fallback 只能配置一次")
			}
			if !p.take(":") {
				return nil, RuleEditor{}, pos.errorf("需要 fallback: DNS 池")
			}
			p.whitespace(false)
			editor.Fallback = p.name()
			if pools[editor.Fallback] == nil {
				return nil, RuleEditor{}, pos.errorf("未定义 DNS fallback 池 %q", editor.Fallback)
			}
		} else {
			if len(routes) >= dnsRuleLimit {
				return nil, RuleEditor{}, pos.errorf("最多配置 %d 条 DNS 规则", dnsRuleLimit)
			}
			calls, target, err := p.rule(kind, negated, start, pos)
			if err != nil {
				return nil, RuleEditor{}, err
			}
			if pools[target] == nil {
				return nil, RuleEditor{}, pos.errorf("未定义 DNS 池 %q", target)
			}
			conditions := make([]func(wire.Question) bool, 0, len(calls))
			editable := EditableRule{Outbound: target, Line: pos.line}
			for _, call := range calls {
				match, err := call.dnsMatch()
				if err != nil {
					return nil, RuleEditor{}, call.position.errorf("%s: %v", call.kind, err)
				}
				conditions = append(conditions, func(question wire.Question) bool {
					return match(question) != call.negated
				})
				editable.Conditions = append(editable.Conditions, EditableCondition{Kind: call.kind, Arguments: call.args, Negated: call.negated})
			}
			routes = append(routes, dns.Route{Upstream: pools[target], Match: func(question wire.Question) bool {
				for _, match := range conditions {
					if !match(question) {
						return false
					}
				}
				return true
			}})
			editor.Rules = append(editor.Rules, editable)
		}
		p.whitespace(false)
		if p.offset != len(p.source) && p.peek() != '\n' {
			return nil, RuleEditor{}, p.position().errorf("规则末尾需要换行")
		}
	}
	if editor.Fallback == "" {
		return nil, RuleEditor{}, p.position().errorf("请配置 DNS fallback 池")
	}
	return pools[editor.Fallback].WithRoutes(routes, hosts), editor, nil
}

func (call syntaxCall) dnsMatch() (func(wire.Question) bool, error) {
	if call.kind != "qname" && call.kind != "qtype" {
		return nil, fmt.Errorf("不支持的匹配函数")
	}
	if len(call.args) == 0 {
		return nil, fmt.Errorf("至少需要一个参数")
	}
	switch call.kind {
	case "qname":
		match, err := call.compileDomain(validQueryName)
		if err != nil {
			return nil, err
		}
		return func(question wire.Question) bool {
			return match(domainName(question.Name))
		}, nil
	default:
		var types []uint16
		for _, arg := range call.args {
			value := strings.ToUpper(arg.Value)
			qtype := wire.StringToType[value]
			if qtype == 0 {
				number, err := strconv.ParseUint(strings.TrimPrefix(value, "TYPE"), 10, 16)
				if err != nil || number == 0 {
					return nil, fmt.Errorf("无效的查询类型 %q", arg.Value)
				}
				qtype = uint16(number)
			}
			types = append(types, qtype)
		}
		return func(question wire.Question) bool { return slices.Contains(types, question.Qtype) }, nil
	}
}

func validQueryName(name string) bool {
	_, valid := wire.IsDomainName(name)
	return valid && !strings.ContainsFunc(name, func(char rune) bool {
		return !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '.' || char == '-' || char == '_')
	})
}

func (p *DNSPool) pool(sockets *dialer.Dialer) (*dns.Pool, error) {
	if p.Strategy == "" {
		p.Strategy = dns.Failover
	}
	switch p.Strategy {
	case dns.Failover, dns.RoundRobin, dns.Parallel:
	default:
		return nil, fmt.Errorf("无效的选取策略")
	}
	if len(p.Servers) == 0 {
		return nil, fmt.Errorf("至少需要一个服务器地址")
	}
	if len(p.Servers) > 8 {
		return nil, fmt.Errorf("每个池最多填写 8 个 DNS 地址")
	}
	if p.CacheSize < 0 || p.CacheSize > 65536 {
		return nil, fmt.Errorf("缓存容量必须在 0 到 65536 之间")
	}
	servers := make([]dns.Upstream, 0, len(p.Servers))
	for i, value := range p.Servers {
		server, err := dns.ParseUpstream(value)
		if err != nil {
			return nil, fmt.Errorf("地址 %d: %w", i+1, err)
		}
		if slices.Contains(servers, server) {
			return nil, fmt.Errorf("地址 %d 重复", i+1)
		}
		servers = append(servers, server)
	}
	return dns.NewPool(sockets, servers, p.Strategy, p.CacheSize), nil
}

func defaultDNS() DNSConfig {
	return DNSConfig{Rules: "fallback: " + outbound.DirectName + "\n"}
}
