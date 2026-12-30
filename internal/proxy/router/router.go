// Package router 为每条会话选择出站。
package router

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/xmapst/xtun/internal/network/dns"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// Decision 记录命中的规则和配置版本，以及选定的出站或 DNS 池。
type Decision struct {
	Outbound outbound.Outbound
	DNS      *dns.Pool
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
	routes       []route
	dns          Decision
}

// New 编译文本路由规则并校验所有出站引用。
func New(outbounds map[string]outbound.Outbound, source string) (*Router, error) {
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
	info.Name = name
	return Decision{Outbound: egress, Info: info, RuleID: id}, nil
}

// Select 为已知的会话信息选择前部命中的规则或兜底出站。
func (r *Router) Select(network string, meta inbound.Metadata) Decision {
	input := newRouteInput(network, meta)
	_, selected := r.selectRoute(&input, nil)
	return selected
}

// Fallback 返回当前生效的兜底出站信息。
func (s *Store) Fallback() outbound.Info {
	return s.current.Load().router.fallback.Info
}

func (r *Router) selectRoute(input *routeInput, inspect func() string) (int, Decision) {
	if r.dns.DNS != nil && input.entry == "tun" && input.destinationPort == 53 {
		return -1, r.dns
	}
	if !input.targetIP.IsValid() || input.domain != "" {
		inspect = nil
	}
	for i, rule := range r.routes {
		// 域名尚未知时先检查其他条件，否定的域名条件也在识别后求值。
		if !rule.matches(*input, false) {
			continue
		}
		if inspect != nil && rule.readsDomain() {
			if domain := domainName(inspect()); validDomain(domain) {
				input.domain = domain
			}
			inspect = nil
		}
		if rule.matches(*input, true) {
			return i, rule.decision
		}
	}
	return len(r.routes), r.fallback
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

// SelectTCP 在首条可能命中的规则需要域名时识别 TCP 流量。
func (s *Store) SelectTCP(meta *inbound.Metadata, inspect func() string) Decision {
	current := s.current.Load()
	input := newRouteInput("tcp", *meta)
	if input.entry != "tun" {
		inspect = nil
	}
	previousDomain := input.domain
	_, selected := current.router.selectRoute(&input, inspect)
	if input.domain != previousDomain {
		meta.Domain = input.domain
	}
	selected.Revision = current.view.Revision
	return selected
}

func newRouteInput(network string, meta inbound.Metadata) routeInput {
	host, port, _ := net.SplitHostPort(meta.Destination)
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
