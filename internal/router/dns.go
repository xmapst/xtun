package router

import (
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/xmapst/xtun/internal/dns"
)

// DNSConfig 分别配置普通 DNS 和代理节点域名解析。
type DNSConfig struct {
	Revision uint64   `json:"revision"`
	Normal   DNSGroup `json:"normal"`
	Proxy    DNSGroup `json:"proxy"`
}

// DNSGroup 定义一组 DNS 服务器地址及查询选取策略。
type DNSGroup struct {
	Servers  []string     `json:"servers"`
	Strategy dns.Strategy `json:"strategy"`
}

func defaultDNS() DNSConfig {
	return DNSConfig{
		Normal: DNSGroup{Servers: []string{"1.1.1.1", "8.8.8.8"}, Strategy: dns.Failover},
		Proxy:  DNSGroup{Servers: []string{}, Strategy: dns.Failover},
	}
}

func (c DNSConfig) clone() DNSConfig {
	c.Normal.Servers = slices.Clone(c.Normal.Servers)
	c.Proxy.Servers = slices.Clone(c.Proxy.Servers)
	return c
}

func (c *DNSConfig) pools(dialer *net.Dialer) (normal, proxy *dns.Pool, err error) {
	normal, err = c.Normal.pool(dialer)
	if err != nil {
		return nil, nil, fmt.Errorf("普通 DNS: %w", err)
	}
	if normal == nil {
		return nil, nil, fmt.Errorf("至少需要一个普通 DNS 地址")
	}
	proxy, err = c.Proxy.pool(dialer)
	if err != nil {
		return nil, nil, fmt.Errorf("代理节点 DNS: %w", err)
	}
	if proxy == nil {
		proxy = normal
	}
	return normal, proxy, nil
}

func (g *DNSGroup) pool(dialer *net.Dialer) (*dns.Pool, error) {
	if g.Strategy == "" {
		g.Strategy = dns.Failover
	}
	switch g.Strategy {
	case dns.Failover, dns.RoundRobin, dns.Parallel:
	default:
		return nil, fmt.Errorf("无效的选取策略")
	}
	if len(g.Servers) > 8 {
		return nil, fmt.Errorf("每组最多填写 8 个 DNS 地址")
	}
	servers := make([]netip.AddrPort, 0, len(g.Servers))
	for i, value := range g.Servers {
		server, err := dnsAddress(value)
		if err != nil {
			return nil, fmt.Errorf("地址 %d: %w", i+1, err)
		}
		if slices.Contains(servers, server) {
			return nil, fmt.Errorf("地址 %d 重复", i+1)
		}
		servers = append(servers, server)
	}
	if len(servers) == 0 {
		g.Servers = []string{}
		return nil, nil
	}
	return dns.NewPool(dialer, servers, g.Strategy), nil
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
