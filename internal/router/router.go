// Package router 为每条会话选择出站。
package router

import (
	"fmt"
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

// Decision 保存为会话选定的出站和规则 ID。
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
	sourceRegex *regexp.Regexp
	targetRegex *regexp.Regexp
	decision    Decision
}

// Router 保存启动时编译好的有序规则和默认出站，供并发会话只读使用。
type Router struct {
	fallback Decision
	dns      Decision
	routes   []route
	nonCIDR  []int
	cidrs    bart.Table[[]int]
}

// New 校验规则和出站引用，并保留规则顺序。
func New(outbounds map[string]outbound.Outbound, fallback string, rules []Rule) (*Router, error) {
	egress := outbounds[fallback]
	if egress == nil {
		return nil, fmt.Errorf("未定义默认出站 %q", fallback)
	}
	r := &Router{fallback: decision(fallback, egress, "default")}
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
			rule: rule, source: source, sourceRegex: sourceRegex, targetRegex: targetRegex,
			decision: decision(rule.Outbound, egress, id),
		})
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

// Select 优先接管透明 DNS，否则使用第一条匹配的规则或默认决策。
func (r *Router) Select(network string, meta inbound.Metadata) Decision {
	if len(r.routes) == 0 && r.dns.DNS == nil {
		return r.fallback
	}
	host, port, _ := net.SplitHostPort(meta.Destination)
	if r.dns.DNS != nil && meta.Entry == "tun" && port == "53" && (network == "tcp" || network == "udp") {
		return r.dns
	}
	ip, _ := netip.ParseAddr(host)
	if ip.IsValid() {
		ip = ip.WithZone("").Unmap()
	} else {
		host = domainName(host)
	}
	source := meta.Source.Addr().WithZone("").Unmap()
	first := len(r.routes)
	for _, i := range r.nonCIDR {
		route := r.routes[i]
		if route.matchesSession(meta.Entry, network, source) && route.matchesTarget(host, ip) {
			first = i
			break
		}
	}
	if ip.IsValid() && first > 0 {
		// 前缀树按前缀长度枚举，代理规则按配置中的位置决定优先级。
		for _, indices := range r.cidrs.Supernets(netip.PrefixFrom(ip, ip.BitLen())) {
			for _, i := range indices {
				if i >= first {
					break
				}
				if r.routes[i].matchesSession(meta.Entry, network, source) {
					first = i
					break
				}
			}
			if first == 0 {
				break
			}
		}
	}
	if first < len(r.routes) {
		return r.routes[first].decision
	}
	return r.fallback
}

func (r route) matchesSession(entry, network string, source netip.Addr) bool {
	return (r.rule.Entry == "" || r.rule.Entry == entry) &&
		(r.rule.Network == "" || r.rule.Network == network) &&
		(!r.source.IsValid() || r.source.Contains(source)) &&
		(r.sourceRegex == nil || source.IsValid() && r.sourceRegex.MatchString(source.String()))
}

func (r route) matchesTarget(host string, ip netip.Addr) bool {
	switch {
	case r.rule.Domain != "":
		return !ip.IsValid() && r.rule.Domain == host
	case r.rule.DomainSuffix != "":
		return !ip.IsValid() && (r.rule.DomainSuffix == host || strings.HasSuffix(host, "."+r.rule.DomainSuffix))
	case r.targetRegex != nil:
		if ip.IsValid() {
			host = ip.String()
		}
		return host != "" && r.targetRegex.MatchString(host)
	default:
		return true
	}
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
