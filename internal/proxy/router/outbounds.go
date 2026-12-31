package router

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

func (c Compiler) compileOutbounds(cfg config.Outbounds, outboundDialer *dialer.Dialer) (map[string]outbound.Outbound, error) {
	directInterface := cfg.Direct.Interface
	if directInterface != "" && !dialer.ValidInterfaceName(directInterface) {
		return nil, fmt.Errorf("直连出口网卡名称无效 %q", directInterface)
	}
	// 代理握手会立即写入。直连目标可能先发数据，须在拨号时发送 SYN。
	directDialer := outboundDialer.WithTCPFastOpen(false)
	egress := map[string]outbound.Outbound{
		outbound.DirectName: outbound.NewDirect(directDialer.WithInterface(directInterface)),
		outbound.RejectName: outbound.NewReject(),
	}

	for i, item := range cfg.Items {
		if !validOutboundName(item.Name) {
			return nil, fmt.Errorf("出站 %d 的名称无效，不能使用保留名称 %s、%s 或 %s", i+1, outbound.DirectType, outbound.RejectType, dnsType)
		}
		if _, ok := egress[item.Name]; ok {
			return nil, fmt.Errorf("出站 %q 重复", item.Name)
		}
		if item.Interface != "" && !dialer.ValidInterfaceName(item.Interface) {
			return nil, fmt.Errorf("出站 %q 的出口网卡名称无效 %q", item.Name, item.Interface)
		}
		if item.Type == outbound.DirectType {
			if item.URL != "" {
				return nil, fmt.Errorf("直连出站 %q 不能配置代理 URL", item.Name)
			}
			egress[item.Name] = outbound.NewDirect(directDialer.WithInterface(item.Interface))
			continue
		}
		u, err := url.Parse(item.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "socks5") {
			return nil, fmt.Errorf("出站 %q 需要 HTTP 或 SOCKS5 URL", item.Name)
		}
		if item.Type != "" && item.Type != u.Scheme {
			return nil, fmt.Errorf("出站 %q 的类型与 URL 不一致", item.Name)
		}
		if c.NewProxy == nil {
			return nil, fmt.Errorf("未配置代理构造器")
		}
		proxy, err := c.NewProxy(u, outboundDialer.WithInterface(item.Interface))
		if err != nil {
			return nil, fmt.Errorf("出站 %q: %w", item.Name, err)
		}
		egress[item.Name] = proxy
	}
	for i := range cfg.Pools {
		pool := &cfg.Pools[i]
		if !validOutboundName(pool.Name) {
			return nil, fmt.Errorf("出站池 %d 的名称无效或使用了保留名称", i+1)
		}
		if _, exists := egress[pool.Name]; exists {
			return nil, fmt.Errorf("出站或出站池 %q 重复", pool.Name)
		}
		group, err := outbound.NewPool(*pool, egress)
		if err != nil {
			return nil, fmt.Errorf("出站池 %q: %w", pool.Name, err)
		}
		egress[pool.Name] = group
	}
	return egress, nil
}

func validOutboundName(name string) bool {
	return validName(name) && name != outbound.DirectType && name != outbound.RejectType && name != dnsType
}

func validName(name string) bool {
	return len(name) > 0 && len(name) <= 48 && !strings.ContainsFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
}
