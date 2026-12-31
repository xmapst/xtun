package router

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type networks uint8

const (
	tcpNetwork networks = 1 << iota
	udpNetwork
	icmpNetwork
	allNetworks = tcpNetwork | udpNetwork | icmpNetwork
)

var mixedProtocols = []string{"http", "connect", "socks4", "socks4a", "socks5"}

type condition struct {
	match    func(routeInput) bool
	kind     string
	text     string
	negated  bool
	domain   bool
	networks networks
}

func (c condition) matches(input routeInput) bool { return c.match(input) != c.negated }

func (call syntaxCall) compile() (condition, error) {
	if len(call.args) == 0 {
		return condition{}, fmt.Errorf("至少需要一个参数")
	}
	compiled := condition{kind: call.kind, negated: call.negated, text: call.text}
	var match func(routeInput) bool
	var err error
	switch call.kind {
	case "domain":
		var domainMatch func(string) bool
		domainMatch, err = call.compileDomain(validDomain)
		match = func(input routeInput) bool { return domainMatch(input.domain) }
		compiled.domain = true
	case "dip", "ip", "sip":
		var contains func(netip.Addr) bool
		contains, err = call.compileAddresses()
		if call.kind == "sip" {
			match = func(input routeInput) bool { return contains(input.source) }
		} else {
			match = func(input routeInput) bool { return contains(input.targetIP) }
		}
	case "dport", "port", "sport", "inport":
		match, err = call.compilePorts()
	case "l4proto":
		match, err = call.compileValues([]string{"tcp", "udp", "icmp"}, func(input routeInput) string { return input.network })
		for _, arg := range call.args {
			switch arg.Value {
			case "tcp":
				compiled.networks |= tcpNetwork
			case "udp":
				compiled.networks |= udpNetwork
			case "icmp":
				compiled.networks |= icmpNetwork
			}
		}
	case "ipversion":
		match, err = call.compileValues([]string{"4", "6"}, func(input routeInput) string {
			switch {
			case input.targetIP.Is4():
				return "4"
			case input.targetIP.Is6():
				return "6"
			default:
				return ""
			}
		})
	case "dscp":
		match, err = call.compileDSCP()
	case "entry":
		match, err = call.compileValues([]string{"mixed", "tun"}, func(input routeInput) string { return input.entry })
	case "protocol":
		match, err = call.compileValues(slices.Concat(mixedProtocols, []string{"tun"}), func(input routeInput) string { return input.protocol })
	default:
		return condition{}, fmt.Errorf("不支持的匹配函数")
	}
	if err != nil {
		return condition{}, err
	}
	compiled.match = match
	return compiled, nil
}

// compileDomain 编译域名候选项，任一候选项匹配即可。
func (call syntaxCall) compileDomain(validName func(string) bool) (func(string) bool, error) {
	matchers := make([]func(string) bool, 0, len(call.args))
	for _, arg := range call.args {
		value := domainName(arg.Value)
		switch arg.Key {
		case "", "full", "suffix":
			if !validName(value) {
				return nil, fmt.Errorf("无效的域名 %q", arg.Value)
			}
			if arg.Key == "full" {
				matchers = append(matchers, func(host string) bool { return host == value })
			} else {
				suffix := "." + value
				matchers = append(matchers, func(host string) bool { return host == value || strings.HasSuffix(host, suffix) })
			}
		case "keyword":
			keyword := strings.ToLower(arg.Value)
			matchers = append(matchers, func(host string) bool { return strings.Contains(host, keyword) })
		case "regex":
			pattern, err := regexp.Compile(arg.Value)
			if err != nil {
				return nil, err
			}
			matchers = append(matchers, pattern.MatchString)
		default:
			return nil, fmt.Errorf("不支持的域名匹配方式 %q", arg.Key)
		}
	}
	return func(domain string) bool {
		return domain != "" && slices.ContainsFunc(matchers, func(match func(string) bool) bool { return match(domain) })
	}, nil
}

func (call syntaxCall) compileAddresses() (func(netip.Addr) bool, error) {
	if len(call.args) == 0 {
		return nil, fmt.Errorf("至少需要一个参数")
	}
	prefixes := make([]netip.Prefix, 0, len(call.args))
	for _, arg := range call.args {
		address, err := netip.ParseAddr(arg.Value)
		if err == nil && address.Zone() == "" {
			address = address.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(arg.Value)
		if err != nil {
			return nil, fmt.Errorf("需要 IP 地址或 CIDR，收到 %q", arg.Value)
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return func(address netip.Addr) bool {
		return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
	}, nil
}

type portRange struct{ first, last uint16 }

func (call syntaxCall) compilePorts() (func(routeInput) bool, error) {
	ranges := make([]portRange, 0, len(call.args))
	for _, arg := range call.args {
		first, last, hasRange := strings.Cut(arg.Value, "-")
		if !hasRange {
			last = first
		}
		low, lowErr := strconv.ParseUint(first, 10, 16)
		high, highErr := strconv.ParseUint(last, 10, 16)
		if lowErr != nil || highErr != nil || low == 0 || high < low {
			return nil, fmt.Errorf("无效的端口或范围 %q", arg.Value)
		}
		ranges = append(ranges, portRange{uint16(low), uint16(high)})
	}
	kind := call.kind
	return func(input routeInput) bool {
		port := input.destinationPort
		switch kind {
		case "sport":
			port = input.sourcePort
		case "inport":
			port = input.inboundPort
		}
		return slices.ContainsFunc(ranges, func(r portRange) bool { return r.first <= port && port <= r.last })
	}, nil
}

func (call syntaxCall) compileValues(allowed []string, value func(routeInput) string) (func(routeInput) bool, error) {
	options := make([]string, 0, len(call.args))
	for _, arg := range call.args {
		if !slices.Contains(allowed, arg.Value) {
			return nil, fmt.Errorf("无效的条件值 %q，可用值为 %s", arg.Value, strings.Join(allowed, ", "))
		}
		options = append(options, arg.Value)
	}
	return func(input routeInput) bool { return slices.Contains(options, value(input)) }, nil
}

func (call syntaxCall) compileDSCP() (func(routeInput) bool, error) {
	var codes uint64
	for _, arg := range call.args {
		value := arg.Value
		base := 10
		if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
			value, base = value[2:], 16
		}
		code, err := strconv.ParseUint(value, base, 6)
		if err != nil {
			return nil, fmt.Errorf("DSCP 应在 0 到 63 之间，收到 %q", arg.Value)
		}
		codes |= 1 << code
	}
	return func(input routeInput) bool { return input.hasDSCP && codes&(1<<input.dscp) != 0 }, nil
}
