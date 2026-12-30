// Package router 为每条会话选择出站。
package router

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gaissmai/bart"

	"github.com/xmapst/xtun/internal/dns"
	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/outbound"
)

// Rule 的条件同时匹配时使用指定的具名出站。空条件匹配任意值。
type Rule struct {
	Entry        string `json:"entry,omitempty"`
	Network      string `json:"network,omitempty"`
	SourceCIDR   string `json:"source_cidr,omitempty"`
	SourceRegex  string `json:"source_regex,omitempty"`
	Domain       string `json:"domain,omitempty"`
	DomainSuffix string `json:"domain_suffix,omitempty"`
	CIDR         string `json:"cidr,omitempty"`
	TargetRegex  string `json:"target_regex,omitempty"`
	Outbound     string `json:"outbound"`
}

// Decision 记录命中的规则和配置版本，以及选定的出站或 DNS 池。
type Decision struct {
	Outbound outbound.Outbound
	DNS      *dns.Pool
	Info     outbound.Info
	RuleID   string
	Revision uint64
}

type route struct {
	rule        Rule
	source      netip.Prefix
	target      netip.Prefix
	sourceRegex *regexp.Regexp
	targetRegex *regexp.Regexp
	decision    Decision
}

// Router 保存编译后的有序规则和默认出站，供并发会话只读使用。
type Router struct {
	outbounds map[string]outbound.Outbound
	fallback  Decision
	dns       Decision
	routes    []route
	nonCIDR   []int
	domains   []int
	cidrs     bart.Table[[]int]
}

// Select 优先接管透明 DNS，否则使用第一条匹配的规则或默认决策。
func (r *Router) Select(network string, meta inbound.Metadata) Decision {
	input := newRouteInput(network, meta)
	if r.interceptsDNS(input) {
		return r.dns
	}
	return r.decisionAt(r.firstMatch(input))
}

type routeInput struct {
	entry, network   string
	port, host       string
	domain           string
	source, targetIP netip.Addr
}

func (r *Router) interceptsDNS(input routeInput) bool {
	return r.dns.DNS != nil && input.entry == "tun" && input.port == "53" &&
		(input.network == "tcp" || input.network == "udp")
}

func (r *Router) firstMatch(input routeInput) int {
	first := len(r.routes)
	for _, i := range r.nonCIDR {
		route := r.routes[i]
		if route.matchesSession(input) && route.matchesTarget(input) {
			first = i
			break
		}
	}
	if input.targetIP.IsValid() && first > 0 {
		// 前缀树按前缀长度枚举，代理规则按配置中的位置决定优先级。
		for _, indices := range r.cidrs.Supernets(netip.PrefixFrom(input.targetIP, input.targetIP.BitLen())) {
			for _, i := range indices {
				if i >= first {
					break
				}
				if r.routes[i].matchesSession(input) {
					first = i
					break
				}
			}
			if first == 0 {
				break
			}
		}
	}
	return first
}

func (r *Router) decisionAt(index int) Decision {
	if index < len(r.routes) {
		return r.routes[index].decision
	}
	return r.fallback
}

func (r route) matchesSession(input routeInput) bool {
	return (r.rule.Entry == "" || r.rule.Entry == input.entry) &&
		(r.rule.Network == "" || r.rule.Network == input.network) && r.matchesSource(input.source)
}

func (r route) matchesSource(source netip.Addr) bool {
	return (!r.source.IsValid() || r.source.Contains(source)) &&
		(r.sourceRegex == nil || source.IsValid() && r.sourceRegex.MatchString(source.String()))
}

func (r route) matchesTarget(input routeInput) bool {
	switch {
	case r.rule.Domain != "":
		return r.rule.Domain == input.domain
	case r.rule.DomainSuffix != "":
		return r.rule.DomainSuffix == input.domain || strings.HasSuffix(input.domain, "."+r.rule.DomainSuffix)
	case r.target.IsValid():
		return r.target.Contains(input.targetIP)
	case r.targetRegex != nil:
		return input.host != "" && r.targetRegex.MatchString(input.host) ||
			input.targetIP.IsValid() && input.domain != "" && r.targetRegex.MatchString(input.domain)
	default:
		return true
	}
}

// SelectTCP 在识别域名可能改变首条命中规则时调用 inspect，并使用同一份配置完成选择。
func (s *Store) SelectTCP(meta *inbound.Metadata, inspect func() string) Decision {
	current := s.current.Load()
	r := current.router
	input := newRouteInput("tcp", *meta)
	selected := r.dns
	if !r.interceptsDNS(input) {
		first := r.firstMatch(input)
		if inspect != nil && input.entry == "tun" && input.targetIP.IsValid() && input.domain == "" {
			for _, index := range r.domains {
				if index >= first {
					break
				}
				if !r.routes[index].matchesSession(input) {
					continue
				}
				if domain := domainName(inspect()); validDomain(domain) {
					meta.Domain, input.domain = domain, domain
					first = r.firstMatch(input)
				}
				break
			}
		}
		selected = r.decisionAt(first)
	}
	selected.Revision = current.view.Revision
	return selected
}

func (r Rule) sourcePrefix() (netip.Prefix, error) {
	if r.SourceCIDR == "" {
		return netip.Prefix{}, nil
	}
	if r.SourceRegex != "" {
		return netip.Prefix{}, fmt.Errorf("源地址只能指定 IP/CIDR 或正则中的一项")
	}
	if ip, err := netip.ParseAddr(r.SourceCIDR); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(r.SourceCIDR)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("源地址必须为有效的 IP 或 CIDR")
	}
	return normalizePrefix(prefix), nil
}

func (r *Rule) normalize() (netip.Prefix, error) {
	var prefix netip.Prefix
	if r.Entry != "" && r.Entry != "mixed" && r.Entry != "tun" {
		return prefix, fmt.Errorf("entry 应为 mixed 或 tun")
	}
	if r.Network != "" && r.Network != "tcp" && r.Network != "udp" {
		return prefix, fmt.Errorf("network 应为 tcp 或 udp")
	}
	targets := 0
	for _, value := range []string{r.Domain, r.DomainSuffix, r.CIDR, r.TargetRegex} {
		if value != "" {
			targets++
		}
	}
	if targets > 1 {
		return prefix, fmt.Errorf("每条规则只能指定完整域名、域名后缀、目标 CIDR 或目标正则中的一项")
	}
	for _, domain := range []*string{&r.Domain, &r.DomainSuffix} {
		if *domain == "" {
			continue
		}
		value := domainName(*domain)
		if !validDomain(value) {
			return prefix, fmt.Errorf("无效的规则域名")
		}
		*domain = value
	}
	if r.CIDR != "" {
		var err error
		prefix, err = netip.ParsePrefix(r.CIDR)
		if err != nil {
			return prefix, fmt.Errorf("无效的目标 CIDR")
		}
	}
	return normalizePrefix(prefix), nil
}

// New 校验规则和出站引用，并保留规则顺序。
func New(outbounds map[string]outbound.Outbound, fallback string, rules []Rule) (*Router, error) {
	egress := outbounds[fallback]
	if egress == nil {
		return nil, fmt.Errorf("未定义默认出站 %q", fallback)
	}
	r := &Router{outbounds: maps.Clone(outbounds), fallback: decision(fallback, egress, "default")}
	for i, rule := range rules {
		id := "rule-" + strconv.Itoa(i+1)
		prefix, err := rule.normalize()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		source, err := rule.sourcePrefix()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		sourceRegex, err := compileRegex(rule.SourceRegex, "源地址")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		targetRegex, err := compileRegex(rule.TargetRegex, "目标")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		egress := outbounds[rule.Outbound]
		if egress == nil {
			return nil, fmt.Errorf("%s: 未定义出站 %q", id, rule.Outbound)
		}
		if egress.Info().Type == "http" && rule.Network != "tcp" {
			return nil, fmt.Errorf("%s: HTTP CONNECT 出站的规则必须选择 TCP", id)
		}
		r.routes = append(r.routes, route{
			rule: rule, source: source, target: prefix, sourceRegex: sourceRegex, targetRegex: targetRegex,
			decision: decision(rule.Outbound, egress, id),
		})
		if (rule.Entry == "" || rule.Entry == "tun") && (rule.Network == "" || rule.Network == "tcp") &&
			(rule.Domain != "" || rule.DomainSuffix != "" || targetRegex != nil) {
			r.domains = append(r.domains, i)
		}
		if prefix.IsValid() {
			indices, _ := r.cidrs.Get(prefix)
			r.cidrs.Insert(prefix, append(indices, i))
		} else {
			r.nonCIDR = append(r.nonCIDR, i)
		}
	}
	return r, nil
}

func decision(name string, egress outbound.Outbound, ruleID string) Decision {
	info := egress.Info()
	info.Name = name
	return Decision{Outbound: egress, Info: info, RuleID: ruleID}
}

func newRouteInput(network string, meta inbound.Metadata) routeInput {
	host, port, _ := net.SplitHostPort(meta.Destination)
	input := routeInput{
		entry: meta.Entry, network: network, port: port,
		source: meta.Source.Addr().WithZone("").Unmap(),
	}
	ip, _ := netip.ParseAddr(host)
	if ip.IsValid() {
		input.targetIP = ip.WithZone("").Unmap()
		input.host = input.targetIP.String()
		input.domain = domainName(meta.Domain)
	} else {
		input.host = domainName(host)
		input.domain = input.host
	}
	return input
}

func compileRegex(pattern, label string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, nil
	}
	expression, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("%s正则无效: %w", label, err)
	}
	return expression, nil
}

func normalizePrefix(prefix netip.Prefix) netip.Prefix {
	addr, bits := prefix.Addr(), prefix.Bits()
	if addr.Is4In6() && bits >= 96 {
		prefix = netip.PrefixFrom(addr.Unmap(), bits-96)
	}
	return prefix.Masked()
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
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
