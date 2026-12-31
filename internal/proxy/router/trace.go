package router

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// TraceRequest 定义要试算的会话和可选的规则草稿。
type TraceRequest struct {
	Entry       string            `json:"entry"`
	Network     string            `json:"network"`
	Protocol    string            `json:"protocol,omitempty"`
	InboundPort uint16            `json:"in_port,omitempty"`
	Source      string            `json:"source,omitempty"`
	Destination string            `json:"destination"`
	Domain      string            `json:"domain,omitempty"`
	Outbounds   *config.Outbounds `json:"outbounds,omitempty"`
	Draft       *string           `json:"draft,omitempty"`
	DSCP        *uint8            `json:"dscp,omitempty"`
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
	Line       int              `json:"line"`
	Outbound   string           `json:"outbound"`
	Matched    bool             `json:"matched"`
	Conditions []TraceCondition `json:"conditions"`
}

// TraceResult 记录试算所用的配置版本、最终决策和规则求值结果。
type TraceResult struct {
	Revision  uint64        `json:"revision"`
	Draft     bool          `json:"draft"`
	RuleID    string        `json:"rule_id"`
	Line      int           `json:"line,omitempty"`
	Outbound  outbound.Info `json:"outbound"`
	Rules     []TraceRule   `json:"rules"`
	Truncated bool          `json:"truncated,omitempty"`
}

// Trace 基于同一份配置快照试算路由。试算只读取规则和请求字段。
func (routes *Router) Trace(req TraceRequest) (TraceResult, error) {
	input, err := req.input()
	if err != nil {
		return TraceResult{}, err
	}
	r := routes
	if req.Draft != nil {
		r, err = parseRules(r.outbounds, *req.Draft)
		if err != nil {
			return TraceResult{}, err
		}
		r.dns = routes.dns
	}
	result := TraceResult{Draft: req.Draft != nil, Rules: []TraceRule{}}
	first, selected, _ := r.selectRoute(input)
	result.RuleID, result.Outbound = selected.RuleID, selected.Info
	if first < 0 {
		return result, nil
	}
	result.Line = r.fallbackLine
	if first < len(r.routes) {
		result.Line = r.routes[first].line
	}
	const maxSteps = 256
	evaluated := min(first+1, len(r.routes))
	result.Truncated = evaluated > maxSteps
	for i := range min(evaluated, maxSteps) {
		rule := r.routes[i]
		result.Rules = append(result.Rules, TraceRule{
			RuleID: rule.decision.RuleID, Line: rule.line, Outbound: rule.decision.Info.Name,
			Matched: i == first, Conditions: rule.traceConditions(input),
		})
	}
	return result, nil
}

func (req TraceRequest) input() (routeInput, error) {
	if req.Entry != "tun" && req.Entry != "mixed" {
		return routeInput{}, fmt.Errorf("入口必须为 TUN 或 Mixed")
	}
	if req.Network != "tcp" && req.Network != "udp" && !(req.Entry == "tun" && req.Network == "icmp") {
		return routeInput{}, fmt.Errorf("协议必须为 TCP、UDP 或 TUN 的 ICMP")
	}
	protocol := req.Protocol
	if req.Entry == "tun" {
		if req.InboundPort != 0 || protocol != "" && protocol != "tun" {
			return routeInput{}, fmt.Errorf("TUN 试算使用 tun 入站类型，无监听端口")
		}
		protocol = "tun"
	} else if protocol != "" {
		if !slices.Contains(mixedProtocols, protocol) || req.Network == "udp" && protocol != "socks5" {
			return routeInput{}, fmt.Errorf("无效的 Mixed 入站协议")
		}
	}
	meta := inbound.Metadata{Entry: req.Entry, Protocol: protocol, InboundPort: req.InboundPort, Destination: req.Destination}
	if req.Network == "icmp" {
		dst, err := netip.ParseAddr(req.Destination)
		if err != nil || !dst.IsGlobalUnicast() || dst.Zone() != "" || req.Domain != "" {
			return routeInput{}, fmt.Errorf("ICMP 目标必须为单播 IP，不支持端口或域名")
		}
		if req.Source != "" {
			src, err := netip.ParseAddr(req.Source)
			if err != nil || !src.IsGlobalUnicast() || src.Zone() != "" || src.Unmap().Is4() != dst.Unmap().Is4() {
				return routeInput{}, fmt.Errorf("ICMP 源地址需要同一地址族的单播 IP，不支持端口")
			}
			meta.Source = netip.AddrPortFrom(src, 0)
		}
	} else {
		host, port, err := net.SplitHostPort(req.Destination)
		portNumber, portErr := strconv.ParseUint(port, 10, 16)
		_, ipErr := netip.ParseAddr(host)
		if err != nil || portErr != nil || portNumber == 0 || (ipErr != nil && !validDomain(domainName(host))) {
			return routeInput{}, fmt.Errorf("目标必须为域名或 IP 加端口")
		}
		meta.Destination = net.JoinHostPort(host, strconv.FormatUint(portNumber, 10))
		meta.Domain = domainName(req.Domain)
		if req.Domain != "" && (req.Entry != "tun" || ipErr != nil || !validDomain(meta.Domain)) {
			return routeInput{}, fmt.Errorf("识别域名仅用于以 IP 为目标的 TUN 会话")
		}
		if req.Source != "" {
			if ip, err := netip.ParseAddr(req.Source); err == nil {
				meta.Source = netip.AddrPortFrom(ip, 0)
			} else if meta.Source, err = netip.ParseAddrPort(req.Source); err != nil {
				return routeInput{}, fmt.Errorf("源地址必须为 IP 或 IP 加端口")
			}
		}
	}
	if req.DSCP != nil {
		if req.Entry != "tun" || *req.DSCP > 63 {
			return routeInput{}, fmt.Errorf("DSCP 仅用于 TUN，取值为 0 到 63")
		}
		meta.DSCP, meta.HasDSCP = *req.DSCP, true
	}
	return newRouteInput(req.Network, meta), nil
}

func (r route) traceConditions(input routeInput) []TraceCondition {
	conditions := make([]TraceCondition, 0, len(r.conditions))
	for _, condition := range r.conditions {
		result := "mismatch"
		if condition.matches(input) {
			result = "match"
		}
		conditions = append(conditions, TraceCondition{Field: condition.kind, Value: condition.text, Result: result})
	}
	return conditions
}
