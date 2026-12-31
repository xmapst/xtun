package router

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	wire "github.com/miekg/dns"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/network/dns"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

const (
	dnsName      = "DNS"
	dnsType      = "dns"
	dnsPoolLimit = 18
	dnsRuleLimit = 128
)

func (c Compiler) compileDNS(cfg config.DNS, egress config.Outbounds) (*dns.Pool, RuleEditor, error) {
	// 系统 DNS 也依赖 DIRECT。DNS 专用出站使用原始拨号器，避免解析上游时
	// 递归进入当前 DNS 规则，也不会推进业务出站池的轮询位置。
	if !slices.ContainsFunc(cfg.Pools, func(p config.DNSPool) bool {
		return p.Outbound != "" && p.Outbound != outbound.DirectName
	}) {
		// 仅用 DIRECT 时无需为 DNS 重建具名出站和池。
		egress.Items, egress.Pools = nil, nil
	}
	exits, err := c.compileOutbounds(egress, c.Dialer)
	if err != nil {
		return nil, RuleEditor{}, &config.SectionError{Section: "outbounds", Err: err}
	}
	pool, editor, err := compileDNS(cfg, exits)
	if err != nil {
		return nil, RuleEditor{}, &config.SectionError{Section: "dns", Err: err}
	}
	return pool, editor, nil
}

func compileDNS(c config.DNS, exits map[string]outbound.Outbound) (*dns.Pool, RuleEditor, error) {
	if len(c.Pools) > dnsPoolLimit {
		return nil, RuleEditor{}, fmt.Errorf("最多配置 %d 个 DNS 池", dnsPoolLimit)
	}
	pools := make(map[string]*dns.Pool, len(c.Pools)+1)
	pools[outbound.DirectName] = dns.NewSystemPool(dnsConnector{exit: exits[outbound.DirectName]})
	for i := range c.Pools {
		poolConfig := c.Pools[i]
		if !validName(poolConfig.Name) {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %d: 需要有效的名称", i+1)
		}
		if poolConfig.Name == outbound.DirectType {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %d: 不能使用保留名称 %q", i+1, poolConfig.Name)
		}
		if pools[poolConfig.Name] != nil {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %q 重复", poolConfig.Name)
		}
		pool, err := compileDNSPool(poolConfig, exits)
		if err != nil {
			return nil, RuleEditor{}, fmt.Errorf("DNS 池 %q: %w", poolConfig.Name, err)
		}
		pools[poolConfig.Name] = pool
	}
	hosts, err := compileHosts(c.Hosts)
	if err != nil {
		return nil, RuleEditor{}, err
	}
	return compileDNSRules(c.Rules, pools, hosts)
}

func compileDNSRules(source string, pools map[string]*dns.Pool, hosts dns.HostTable) (*dns.Pool, RuleEditor, error) {
	p := routingParser{source: source, line: 1}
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
			var sources []func(netip.Addr) bool
			var conditions []func(wire.Question) bool
			editable := EditableRule{Outbound: target, Line: pos.line}
			for _, call := range calls {
				editable.Conditions = append(editable.Conditions, EditableCondition{Kind: call.kind, Arguments: call.args, Negated: call.negated})
				if call.kind == "sip" {
					match, err := call.compileAddresses()
					if err != nil {
						return nil, RuleEditor{}, call.position.errorf("sip: %v", err)
					}
					sources = append(sources, func(source netip.Addr) bool { return match(source) != call.negated })
					continue
				}
				match, err := call.dnsMatch()
				if err != nil {
					return nil, RuleEditor{}, call.position.errorf("%s: %v", call.kind, err)
				}
				conditions = append(conditions, func(question wire.Question) bool {
					return match(question) != call.negated
				})
			}
			route := dns.Route{Upstream: pools[target]}
			if len(sources) > 0 {
				route.Source = func(source netip.Addr) bool {
					for _, match := range sources {
						if !match(source) {
							return false
						}
					}
					return true
				}
			}
			route.Match = func(question wire.Question) bool {
				for _, match := range conditions {
					if !match(question) {
						return false
					}
				}
				return true
			}
			routes = append(routes, route)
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

// dnsConnector 通过指定的出站或出站池连接 DNS 服务器。
type dnsConnector struct{ exit outbound.Outbound }

func (c dnsConnector) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	connection, err := c.exit.DialContext(ctx, network, address)
	return connection.Conn, err
}

func compileDNSPool(p config.DNSPool, exits map[string]outbound.Outbound) (*dns.Pool, error) {
	exit := exits[p.Outbound]
	if exit == nil || exit.Info().Type == outbound.RejectType {
		return nil, fmt.Errorf("不可用的 DNS 出站 %q", p.Outbound)
	}
	tcpOnly := exit.Info().Type == "http"
	if group, ok := exit.(*outbound.Pool); ok {
		tcpOnly = !group.SupportsUDP()
	}
	strategy := dns.Strategy(p.Strategy)
	switch strategy {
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
		if err == nil && tcpOnly {
			server, err = server.TCPOnly()
		}
		if err != nil {
			return nil, fmt.Errorf("地址 %d: %w", i+1, err)
		}
		if slices.Contains(servers, server) {
			return nil, fmt.Errorf("地址 %d 重复", i+1)
		}
		servers = append(servers, server)
	}
	return dns.NewPool(dnsConnector{exit: exit}, servers, strategy, p.CacheSize), nil
}
