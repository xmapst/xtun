package router

import (
	"fmt"
	"net/netip"
	"strings"

	wire "github.com/miekg/dns"

	"github.com/xmapst/xtun/internal/network/dns"
)

func (c *DNSConfig) compileHosts() (dns.HostTable, error) {
	hosts := make([]dns.Host, 0, len(c.Hosts))
	names := make(map[string]struct{}, len(c.Hosts))
	for i := range c.Hosts {
		binding := &c.Hosts[i]
		host, err := binding.compile()
		if err != nil {
			return dns.HostTable{}, fmt.Errorf("Hosts 第 %d 项: %w", i+1, err)
		}
		if _, exists := names[host.Name]; exists {
			return dns.HostTable{}, fmt.Errorf("Hosts 域名 %q 重复", binding.Name)
		}
		names[host.Name] = struct{}{}
		hosts = append(hosts, host)
	}
	return dns.CompileHosts(hosts)
}

func (h *DNSHost) compile() (dns.Host, error) {
	h.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h.Name)), ".")
	suffix := strings.TrimPrefix(h.Name, "*.")
	if len(h.Name) > 253 || !validHostName(suffix) {
		return dns.Host{}, fmt.Errorf("域名无效，可使用 *.example.com 形式的通配符")
	}
	host := dns.Host{Name: wire.Fqdn(h.Name)}
	h.Target = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h.Target)), ".")
	if (len(h.Addresses) == 0) == (h.Target == "") {
		return dns.Host{}, fmt.Errorf("请配置地址列表或重定向域名")
	}
	if h.Target != "" {
		if !validHostName(h.Target) {
			return dns.Host{}, fmt.Errorf("重定向目标必须是完整域名")
		}
		host.Target = wire.Fqdn(h.Target)
		return host, nil
	}
	seen := make(map[netip.Addr]struct{}, len(h.Addresses))
	for i, value := range h.Addresses {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || address.Zone() != "" {
			return dns.Host{}, fmt.Errorf("地址 %d 必须为 IPv4 或 IPv6", i+1)
		}
		address = address.Unmap()
		if _, exists := seen[address]; exists {
			return dns.Host{}, fmt.Errorf("地址 %d 重复", i+1)
		}
		seen[address] = struct{}{}
		h.Addresses[i] = address.String()
		host.Addresses = append(host.Addresses, address)
	}
	return host, nil
}

func validHostName(name string) bool {
	if name == "" || strings.HasSuffix(name, ".") || !validQueryName(name) {
		return false
	}
	_, err := netip.ParseAddr(name)
	return err != nil
}
