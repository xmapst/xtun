package router

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	wire "github.com/miekg/dns"

	"github.com/xmapst/xtun/internal/dns"
)

// DNSConfig 保存具名解析池、默认池、节点解析池和有序查询规则。
type DNSConfig struct {
	Revision    uint64    `json:"revision"`
	DefaultPool string    `json:"default_pool"`
	NodePool    string    `json:"node_pool"`
	Pools       []DNSPool `json:"pools"`
	Rules       []DNSRule `json:"rules"`
}

// DNSPool 定义可由默认解析、节点解析和查询规则共用的具名池。
type DNSPool struct {
	Name      string       `json:"name"`
	Servers   []string     `json:"servers"`
	Strategy  dns.Strategy `json:"strategy"`
	CacheSize int          `json:"cache_size"`
}

// DNSRule 为符合后缀和查询类型条件的请求指定解析池。空条件匹配任意值。
type DNSRule struct {
	DomainSuffix string `json:"domain_suffix,omitempty"`
	QType        string `json:"qtype,omitempty"`
	Upstream     string `json:"upstream"`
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
	c.Rules = slices.Clone(c.Rules)
	return c
}

func (s *Store) compileDNS(config *DNSConfig) (*dns.Pool, *dns.Pool, error) {
	current := s.current.Load()
	if current != nil && current.config.dns.Revision == config.Revision {
		return current.router.dns.DNS, current.nodeDNS, nil
	}
	return config.pools(s.dialer)
}

func (c *DNSConfig) pools(dialer *net.Dialer) (*dns.Pool, *dns.Pool, error) {
	// 复制切片后再规范化配置，避免修改已发布的快照。
	*c = c.clone()
	if len(c.Pools) > dnsPoolLimit || len(c.Rules) > dnsRuleLimit {
		return nil, nil, fmt.Errorf("最多配置 %d 个 DNS 池和 %d 条查询规则", dnsPoolLimit, dnsRuleLimit)
	}
	pools := make(map[string]*dns.Pool, len(c.Pools))
	for i := range c.Pools {
		config := &c.Pools[i]
		if !validName(config.Name) {
			return nil, nil, fmt.Errorf("DNS 池 %d: 需要有效的名称", i+1)
		}
		if pools[config.Name] != nil {
			return nil, nil, fmt.Errorf("DNS 池 %q 重复", config.Name)
		}
		pool, err := config.pool(dialer)
		if err != nil {
			return nil, nil, fmt.Errorf("DNS 池 %q: %w", config.Name, err)
		}
		pools[config.Name] = pool
	}
	fallback := pools[c.DefaultPool]
	if fallback == nil {
		return nil, nil, fmt.Errorf("未定义默认 DNS 池 %q", c.DefaultPool)
	}
	node := fallback
	if c.NodePool != "" {
		node = pools[c.NodePool]
		if node == nil {
			return nil, nil, fmt.Errorf("未定义代理节点 DNS 池 %q", c.NodePool)
		}
	}
	routes := make([]dns.Route, 0, len(c.Rules))
	for i := range c.Rules {
		route, err := c.Rules[i].compile(pools)
		if err != nil {
			return nil, nil, fmt.Errorf("DNS 规则 %d: %w", i+1, err)
		}
		routes = append(routes, route)
	}
	// 节点解析直接使用所选池，查询规则仅作用于客户端解析。
	return fallback.WithRoutes(routes), node, nil
}

func (r *DNSRule) compile(pools map[string]*dns.Pool) (dns.Route, error) {
	pool := pools[r.Upstream]
	if pool == nil {
		return dns.Route{}, fmt.Errorf("未定义 DNS 池 %q", r.Upstream)
	}
	suffix := strings.ToLower(strings.TrimSpace(r.DomainSuffix))
	if suffix != "" {
		_, valid := wire.IsDomainName(suffix)
		if !valid || suffix == "." || strings.ContainsFunc(suffix, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
		}) {
			return dns.Route{}, fmt.Errorf("无效的域名后缀")
		}
		suffix = wire.Fqdn(suffix)
	}
	r.DomainSuffix = strings.TrimSuffix(suffix, ".")
	r.QType = strings.ToUpper(strings.TrimSpace(r.QType))
	var qtype uint16
	if r.QType != "" {
		qtype = wire.StringToType[r.QType]
		if qtype == 0 {
			value, err := strconv.ParseUint(strings.TrimPrefix(r.QType, "TYPE"), 10, 16)
			if err != nil || value == 0 {
				return dns.Route{}, fmt.Errorf("无效的查询类型 %q", r.QType)
			}
			qtype = uint16(value)
		}
	}
	return dns.Route{Suffix: suffix, Type: qtype, Upstream: pool}, nil
}

func (p *DNSPool) pool(dialer *net.Dialer) (*dns.Pool, error) {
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
	servers := make([]netip.AddrPort, 0, len(p.Servers))
	for i, value := range p.Servers {
		server, err := dnsAddress(value)
		if err != nil {
			return nil, fmt.Errorf("地址 %d: %w", i+1, err)
		}
		if slices.Contains(servers, server) {
			return nil, fmt.Errorf("地址 %d 重复", i+1)
		}
		servers = append(servers, server)
	}
	return dns.NewPool(dialer, servers, p.Strategy, p.CacheSize), nil
}

func defaultDNS() DNSConfig {
	return DNSConfig{
		DefaultPool: "normal",
		Pools: []DNSPool{{
			Name: "normal", Servers: []string{"1.1.1.1", "8.8.8.8"}, Strategy: dns.Failover,
		}},
	}
}

func dnsAddress(value string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(value)
	if err != nil {
		if ip, ipErr := netip.ParseAddr(value); ipErr == nil {
			addr = netip.AddrPortFrom(ip, 53)
		}
	}
	ip := addr.Addr().Unmap()
	if !ip.IsValid() || addr.Port() == 0 || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.AddrPort{}, fmt.Errorf("需要单播 IP 或 IP:端口")
	}
	return netip.AddrPortFrom(ip, addr.Port()), nil
}
