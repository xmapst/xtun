package router

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/xmapst/xtun/internal/inbound"
	"github.com/xmapst/xtun/internal/outbound"
)

// TraceRequest 定义要试算的会话和可选的规则草稿。
type TraceRequest struct {
	Entry       string  `json:"entry"`
	Network     string  `json:"network"`
	Source      string  `json:"source,omitempty"`
	Destination string  `json:"destination"`
	Domain      string  `json:"domain,omitempty"`
	Draft       *[]Rule `json:"draft,omitempty"`
}

// TraceCondition 记录单项条件的配置值和匹配状态。
type TraceCondition struct {
	Field  string `json:"field"`
	Value  string `json:"value"`
	Result string `json:"result"`
}

// TraceRule 记录一条已求值的规则及其条件。
type TraceRule struct {
	RuleID     string           `json:"rule_id"`
	Outbound   string           `json:"outbound"`
	Matched    bool             `json:"matched"`
	Conditions []TraceCondition `json:"conditions"`
}

// TraceResult 记录试算所用的配置版本、最终决策和规则求值结果。
type TraceResult struct {
	Revision  uint64        `json:"revision"`
	Draft     bool          `json:"draft"`
	RuleID    string        `json:"rule_id"`
	Outbound  outbound.Info `json:"outbound"`
	Rules     []TraceRule   `json:"rules"`
	Truncated bool          `json:"truncated,omitempty"`
}

// Trace 基于同一份配置快照试算路由。试算只读取规则和请求字段。
func (s *Store) Trace(req TraceRequest) (TraceResult, error) {
	input, err := req.input()
	if err != nil {
		return TraceResult{}, err
	}
	current := s.current.Load()
	r := current.router
	if req.Draft != nil {
		r, err = New(r.outbounds, r.fallback.Info.Name, *req.Draft)
		if err != nil {
			return TraceResult{}, err
		}
		r.dns = current.router.dns
	}
	result := TraceResult{Revision: current.view.Revision, Draft: req.Draft != nil, Rules: []TraceRule{}}
	if r.interceptsDNS(input) {
		result.RuleID, result.Outbound = r.dns.RuleID, r.dns.Info
		return result, nil
	}
	first := r.firstMatch(input)
	selected := r.decisionAt(first)
	result.RuleID, result.Outbound = selected.RuleID, selected.Info
	const maxSteps = 256
	evaluated := min(first+1, len(r.routes))
	result.Truncated = evaluated > maxSteps
	for i := range min(evaluated, maxSteps) {
		rule := r.routes[i]
		result.Rules = append(result.Rules, TraceRule{
			RuleID: rule.decision.RuleID, Outbound: rule.decision.Info.Name,
			Matched: i == first, Conditions: rule.traceConditions(input),
		})
	}
	return result, nil
}

func (req TraceRequest) input() (routeInput, error) {
	if req.Entry != "tun" && req.Entry != "mixed" {
		return routeInput{}, fmt.Errorf("入口必须为 TUN 或 Mixed")
	}
	if req.Network != "tcp" && req.Network != "udp" {
		return routeInput{}, fmt.Errorf("协议必须为 TCP 或 UDP")
	}
	host, port, err := net.SplitHostPort(req.Destination)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	_, ipErr := netip.ParseAddr(host)
	if err != nil || portErr != nil || portNumber == 0 || (ipErr != nil && !validDomain(domainName(host))) {
		return routeInput{}, fmt.Errorf("目标必须为域名或 IP 加端口")
	}
	domain := domainName(req.Domain)
	if req.Domain != "" && (req.Entry != "tun" || req.Network != "tcp" || ipErr != nil || !validDomain(domain)) {
		return routeInput{}, fmt.Errorf("识别域名仅用于以 IP 为目标的 TUN TCP 会话")
	}
	var source netip.AddrPort
	if req.Source != "" {
		if ip, err := netip.ParseAddr(req.Source); err == nil {
			source = netip.AddrPortFrom(ip, 0)
		} else if source, err = netip.ParseAddrPort(req.Source); err != nil {
			return routeInput{}, fmt.Errorf("源地址必须为 IP 或 IP 加端口")
		}
	}
	return newRouteInput(req.Network, inbound.Metadata{
		Entry: req.Entry, Source: source, Domain: domain,
		Destination: net.JoinHostPort(host, strconv.FormatUint(portNumber, 10)),
	}), nil
}

func (r route) traceConditions(input routeInput) []TraceCondition {
	conditions := make([]TraceCondition, 0, 4)
	add := func(field, value string, available, matched bool) {
		if value == "" {
			return
		}
		result := "mismatch"
		if !available {
			result = "missing"
		} else if matched {
			result = "match"
		}
		conditions = append(conditions, TraceCondition{Field: field, Value: value, Result: result})
	}
	add("entry", r.rule.Entry, true, r.rule.Entry == input.entry)
	add("network", r.rule.Network, true, r.rule.Network == input.network)
	if r.source.IsValid() {
		add("source_cidr", r.rule.SourceCIDR, input.source.IsValid(), r.matchesSource(input.source))
	}
	if r.sourceRegex != nil {
		add("source_regex", r.rule.SourceRegex, input.source.IsValid(), r.matchesSource(input.source))
	}
	targetMatch := r.matchesTarget(input)
	add("domain", r.rule.Domain, input.domain != "", targetMatch)
	add("domain_suffix", r.rule.DomainSuffix, input.domain != "", targetMatch)
	add("cidr", r.rule.CIDR, input.targetIP.IsValid(), targetMatch)
	add("target_regex", r.rule.TargetRegex, input.host != "", targetMatch)
	return conditions
}
