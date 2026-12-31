// Package config 定义 config.yaml 的可写配置。运行时对象和管理端派生字段不参与落盘。
package config

import (
	"net/netip"
	"slices"
	"strings"
)

// RawConfig 是一个完整的配置文档。各分区独立校验写入版本。
type RawConfig struct {
	Settings  Settings  `yaml:"settings"`
	Outbounds Outbounds `yaml:"outbounds"`
	Routing   Routing   `yaml:"routing"`
	DNS       DNS       `yaml:"dns"`
}

// Revision 标识当前配置，供快照、路由试算和会话日志使用。
func (c RawConfig) Revision() uint64 {
	return c.Settings.Revision + c.Outbounds.Revision + c.Routing.Revision + c.DNS.Revision
}

// Default 为缺省的配置分区和字段提供初始值。
func Default() RawConfig {
	return RawConfig{
		Settings: Settings{
			BypassMark: 0x100, SessionLogMode: "auto",
			Sniffer:        Sniffer{Mode: "auto", TimeoutMS: 300},
			TrustedProxies: []string{"::1/128", "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		},
		Routing: Routing{Rules: "fallback: DIRECT\n"},
		DNS:     DNS{Rules: "fallback: DIRECT\n"},
	}
}

// Settings 保存通用设置。BypassMark 在进程启动时生效。
type Settings struct {
	Sniffer        Sniffer  `json:"sniffer" yaml:"sniffer"`
	Revision       uint64   `json:"revision" yaml:"revision"`
	BypassMark     uint32   `json:"bypass_mark" yaml:"bypass_mark"`
	TrustedProxies []string `json:"trusted_proxies" yaml:"trusted_proxies"`
	SessionLogMode string   `json:"session_log_mode" yaml:"session_log_mode"`
}

// Sniffer 控制透明流量的域名识别。超时为单次识别的总预算。
type Sniffer struct {
	Mode      string `json:"mode" yaml:"mode"`
	TimeoutMS int    `json:"timeout_ms" yaml:"timeout_ms"`
}

// Clone 返回不共享信任列表的设置。
func (s Settings) Clone() Settings {
	s.TrustedProxies = append([]string{}, s.TrustedProxies...)
	return s
}

// Routing 保存按顺序匹配的路由规则及兜底目标。
type Routing struct {
	Revision uint64 `json:"revision" yaml:"revision"`
	Rules    string `json:"rules" yaml:"rules"`
}

// Outbounds 将内置直连、具名出站和出站池分开配置。
type Outbounds struct {
	Revision uint64         `json:"revision" yaml:"revision"`
	Direct   Direct         `json:"direct" yaml:"direct"`
	Items    []Outbound     `json:"items" yaml:"items"`
	Pools    []OutboundPool `json:"pools" yaml:"pools"`
}

// Direct 是内置 DIRECT 的出口设置。
type Direct struct {
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
}

// Outbound 的 URL 可能含有凭据，仅用于写入和建立连接。
type Outbound struct {
	Name      string `json:"name" yaml:"name"`
	Type      string `json:"type,omitempty" yaml:"type,omitempty"`
	URL       string `json:"url,omitempty" yaml:"url,omitempty"`
	Interface string `json:"interface,omitempty" yaml:"interface,omitempty"`
}

// OutboundPool 按优先顺序引用具体出站，成员沿用各自的网卡。
type OutboundPool struct {
	Name     string   `json:"name" yaml:"name"`
	Strategy string   `json:"strategy" yaml:"strategy"`
	Members  []string `json:"members" yaml:"members"`
}

// ClonePools 复制池和成员列表，不包含代理 URL。
func (o Outbounds) ClonePools() []OutboundPool {
	pools := append([]OutboundPool{}, o.Pools...)
	for i := range pools {
		pools[i].Members = slices.Clone(pools[i].Members)
	}
	return pools
}

// Clone 复制可独立编辑的出站分区。
func (o Outbounds) Clone() Outbounds {
	o.Items = slices.Clone(o.Items)
	o.Pools = o.ClonePools()
	return o
}

// DNS 保存上游池、Hosts 绑定及查询规则。
type DNS struct {
	Revision uint64    `json:"revision" yaml:"revision"`
	Pools    []DNSPool `json:"pools" yaml:"pools"`
	Hosts    []DNSHost `json:"hosts" yaml:"hosts"`
	Rules    string    `json:"rules" yaml:"rules"`
}

// DNSPool 通过出站名引用连接策略，默认使用 DIRECT。
type DNSPool struct {
	Name      string   `json:"name" yaml:"name"`
	Outbound  string   `json:"outbound" yaml:"outbound"`
	Servers   []string `json:"servers" yaml:"servers"`
	Strategy  string   `json:"strategy" yaml:"strategy"`
	CacheSize int      `json:"cache_size" yaml:"cache_size"`
}

// DNSHost 将域名绑定到地址列表或重定向目标。
type DNSHost struct {
	Name      string   `json:"name" yaml:"name"`
	Addresses []string `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	Target    string   `json:"target,omitempty" yaml:"target,omitempty"`
}

// Clone 复制池、上游地址和 Hosts 列表。
func (d DNS) Clone() DNS {
	d.Pools = append([]DNSPool{}, d.Pools...)
	for i := range d.Pools {
		d.Pools[i].Servers = slices.Clone(d.Pools[i].Servers)
	}
	d.Hosts = append([]DNSHost{}, d.Hosts...)
	for i := range d.Hosts {
		d.Hosts[i].Addresses = slices.Clone(d.Hosts[i].Addresses)
	}
	return d
}

// Normalize 填充嵌套列表中无法由 YAML 解码器预置的默认值。
func (o *Outbounds) Normalize() {
	for i := range o.Pools {
		if o.Pools[i].Strategy == "" {
			o.Pools[i].Strategy = "failover"
		}
	}
}

// Normalize 统一 DNS 的默认出站、选取策略及 Hosts 表达形式。
func (d *DNS) Normalize() {
	for i := range d.Pools {
		p := &d.Pools[i]
		if p.Outbound == "" {
			p.Outbound = "DIRECT"
		}
		if p.Strategy == "" {
			p.Strategy = "failover"
		}
	}
	for i := range d.Hosts {
		host := &d.Hosts[i]
		host.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host.Name)), ".")
		host.Target = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host.Target)), ".")
		for j, raw := range host.Addresses {
			if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && addr.Zone() == "" {
				host.Addresses[j] = addr.Unmap().String()
			}
		}
	}
}
