// Package router 为每条会话选择出站。
package router

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/network/dns"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// Decision 记录命中的规则和配置版本，以及选定的出站或 DNS 池。
type Decision struct {
	Outbound outbound.Outbound
	DNS      *dns.Pool
	// Resolver 仅在出站域名需要按客户端来源解析时设置。
	Resolver *dns.Pool
	Info     outbound.Info
	RuleID   string
	Revision uint64
}

type route struct {
	conditions []condition
	decision   Decision
	line       int
}

type routeInput struct {
	entry, network, protocol                 string
	domain                                   string
	source, targetIP                         netip.Addr
	sourcePort, destinationPort, inboundPort uint16
	dscp                                     uint8
	hasDSCP                                  bool
}

// Router 保存编译后的有序规则和兜底出站，供并发会话只读使用。
type Router struct {
	outbounds    map[string]outbound.Outbound
	fallback     Decision
	fallbackLine int
	editor       RuleEditor
	dnsEditor    RuleEditor
	routes       []route
	dns          Decision
}

// parseRules 编译文本路由规则并校验所有出站引用。
func parseRules(outbounds map[string]outbound.Outbound, source string) (*Router, error) {
	r := &Router{outbounds: outbounds}
	p := routingParser{source: source, line: 1}
	for {
		p.whitespace(true)
		if p.offset == len(source) {
			break
		}
		start, pos := p.offset, p.position()
		negated := p.take("!")
		p.whitespace(false)
		name := p.name()
		p.whitespace(false)
		if name == "fallback" && !negated {
			if r.fallback.Outbound != nil {
				return nil, pos.errorf("fallback 只能配置一次")
			}
			if !p.take(":") {
				return nil, p.position().errorf("需要 fallback: 出站")
			}
			p.whitespace(false)
			choice, err := r.outbound(p.name(), "default", allNetworks)
			if err != nil {
				return nil, pos.errorf("%v", err)
			}
			r.fallback = choice
			r.editor.Fallback = choice.Info.Name
			r.fallbackLine = pos.line
		} else {
			calls, egress, err := p.rule(name, negated, start, pos)
			if err != nil {
				return nil, err
			}
			mask := allNetworks
			conditions := make([]condition, 0, len(calls))
			editable := EditableRule{Outbound: egress, Line: pos.line}
			for _, call := range calls {
				compiled, err := call.compile()
				if err != nil {
					return nil, call.position.errorf("%s: %v", call.kind, err)
				}
				conditions = append(conditions, compiled)
				editable.Conditions = append(editable.Conditions, EditableCondition{Kind: call.kind, Arguments: call.args, Negated: call.negated})
				if compiled.networks != 0 {
					allowed := compiled.networks
					if compiled.negated {
						allowed = allNetworks &^ allowed
					}
					mask &= allowed
				}
			}
			choice, err := r.outbound(egress, "rule-"+strconv.Itoa(len(r.routes)+1), mask)
			if err != nil {
				return nil, pos.errorf("%v", err)
			}
			r.routes = append(r.routes, route{conditions: conditions, decision: choice, line: pos.line})
			r.editor.Rules = append(r.editor.Rules, editable)
		}
		p.whitespace(false)
		if p.offset != len(source) && p.peek() != '\n' {
			return nil, p.position().errorf("规则末尾需要换行")
		}
	}
	if r.fallback.Outbound == nil {
		return nil, p.position().errorf("请配置 fallback: 出站")
	}
	return r, nil
}

func (r *Router) outbound(name, id string, mask networks) (Decision, error) {
	egress := r.outbounds[name]
	if egress == nil {
		return Decision{}, fmt.Errorf("未定义出站 %q", name)
	}
	info := egress.Info()
	if info.Type == "http" && mask != tcpNetwork {
		return Decision{}, fmt.Errorf("HTTP CONNECT 出站仅用于限定为 TCP 的规则")
	}
	if pool, ok := egress.(*outbound.Pool); ok && mask != tcpNetwork && !pool.SupportsUDP() {
		return Decision{}, fmt.Errorf("出站池 %q 仅含 HTTP CONNECT 成员，只能用于限定为 TCP 的规则", name)
	}
	if mask == icmpNetwork && !supportsICMP(egress) {
		return Decision{}, fmt.Errorf("ICMP 规则需要直连、含直连成员的出站池或 REJECT")
	}
	info.Name = name
	return Decision{Outbound: egress, Info: info, RuleID: id}, nil
}

func supportsICMP(egress outbound.Outbound) bool {
	if pool, ok := egress.(*outbound.Pool); ok {
		return pool.SupportsICMP()
	}
	return egress.Info().Type == outbound.DirectType || egress.Info().Type == outbound.RejectType
}

// Select 为已知的会话信息选择前部命中的规则或兜底出站。
func (r *Router) Select(network string, meta inbound.Metadata) Decision {
	input := newRouteInput(network, meta)
	_, selected, _ := r.selectRoute(input)
	return selected
}

// Fallback 返回当前生效的兜底出站信息。
func (r *Router) Fallback() outbound.Info {
	return r.fallback.Info
}

// selectRoute 同时返回不依赖识别结果的初选和域名可能影响首条命中的标记。
func (r *Router) selectRoute(input routeInput) (int, Decision, bool) {
	first, selected, need := r.matchRoute(input)
	// 宽泛规则可能命中仅支持 TCP/UDP 的代理，此时拒绝，避免绕过策略直连。
	if input.network == "icmp" && !supportsICMP(selected.Outbound) {
		selected.Outbound = r.outbounds[outbound.RejectName]
		selected.Info = outbound.Info{Name: outbound.RejectName, Type: outbound.RejectType}
	}
	return first, selected, need
}

func (r *Router) matchRoute(input routeInput) (int, Decision, bool) {
	if r.dns.DNS != nil && input.entry == "tun" && input.destinationPort == 53 {
		return -1, r.dns, false
	}
	needsDomain := false
	for i, rule := range r.routes {
		if !rule.matches(input, false) {
			continue
		}
		if input.domain == "" && rule.readsDomain() {
			needsDomain = true
		}
		if rule.matches(input, true) {
			return i, rule.decision, needsDomain
		}
	}
	return len(r.routes), r.fallback, needsDomain
}

func (r route) matches(input routeInput, domain bool) bool {
	for _, condition := range r.conditions {
		if condition.domain == domain && !condition.matches(input) {
			return false
		}
	}
	return true
}

func (r route) readsDomain() bool {
	for _, condition := range r.conditions {
		if condition.domain {
			return true
		}
	}
	return false
}

// SessionRoutes 是一次选路使用的只读配置。
type SessionRoutes struct {
	Router   *Router
	Revision uint64
	Sniffer  config.Sniffer
}

// Plan 在等待首包前排除 DNS、已知域名、不可改变的拒绝和不需要识别的流量。
func (r SessionRoutes) Plan(network string, meta inbound.Metadata) (Decision, bool) {
	input := newRouteInput(network, meta)
	_, selected, need := r.Router.selectRoute(input)
	selected.Revision = r.Revision
	if network == "icmp" || r.Sniffer.Mode == "off" || input.entry != "tun" || !input.targetIP.IsValid() || input.domain != "" || selected.DNS != nil {
		return selected, false
	}
	if need || r.Sniffer.Mode != "auto" || selected.Info.Type == outbound.RejectType {
		return selected, need
	}
	// UDP 在入口按 QUIC Initial 首部过滤，无需限制端口。
	switch input.destinationPort {
	case 80, 443, 853, 8080, 8443:
		return selected, true
	}
	return selected, network == "udp"
}

// WithDomain 只将域名用于匹配和展示，连接目标始终是原始 IP。
func (r SessionRoutes) WithDomain(network string, meta *inbound.Metadata, selected Decision, domain, protocol string) Decision {
	domain = domainName(domain)
	if domain == "" || !validDomain(domain) {
		return selected
	}
	meta.Domain = domain
	meta.SniffedProtocol = protocol
	selected = r.Router.Select(network, *meta)
	selected.Revision = r.Revision
	return selected
}

func newRouteInput(network string, meta inbound.Metadata) routeInput {
	host, port, _ := net.SplitHostPort(meta.Destination)
	if network == "icmp" {
		host = meta.Destination
	}
	portNumber, _ := strconv.ParseUint(port, 10, 16)
	input := routeInput{
		entry: meta.Entry, network: network, protocol: meta.Protocol,
		source: meta.Source.Addr().WithZone("").Unmap(), sourcePort: meta.Source.Port(),
		destinationPort: uint16(portNumber), inboundPort: meta.InboundPort,
		dscp: meta.DSCP, hasDSCP: meta.HasDSCP,
	}
	ip, _ := netip.ParseAddr(host)
	if ip.IsValid() {
		input.targetIP = ip.WithZone("").Unmap()
		input.domain = domainName(meta.Domain)
	} else {
		input.domain = domainName(host)
	}
	return input
}

func domainName(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func validDomain(host string) bool {
	if len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
				return false
			}
		}
	}
	return true
}
