package router

import (
	"net/url"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/network/dns"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// Compiler 根据启动时确定的套接字策略构建独立的 DNS 和业务出站。
type Compiler struct {
	Dialer   *dialer.Dialer
	NewProxy func(*url.URL, dialer.Connector) (outbound.Outbound, error)
}

// Compile 编译已设置默认值的配置。构建过程只读取传入的分区。
func (c Compiler) Compile(egress config.Outbounds, routing config.Routing, resolver config.DNS) (*Router, error) {
	pool, editor, err := c.compileDNS(resolver, egress)
	if err != nil {
		return nil, err
	}
	exits, err := c.compileOutbounds(egress, c.Dialer.WithOutboundResolver(pool.Resolver(), pool.UsesSource()))
	if err != nil {
		return nil, &config.SectionError{Section: "outbounds", Err: err}
	}
	return compileRoutes(exits, routing.Rules, pool, editor)
}

// WithRules 仅替换路由，保留已有的 DNS 缓存和出站池轮询位置。
func (r *Router) WithRules(source string) (*Router, error) {
	return compileRoutes(r.outbounds, source, r.dns.DNS, r.dnsEditor)
}

func compileRoutes(egress map[string]outbound.Outbound, source string, dnsPool *dns.Pool, editor RuleEditor) (*Router, error) {
	routes, err := parseRules(egress, source)
	if err != nil {
		return nil, &config.SectionError{Section: "routing", Err: err}
	}
	routes.dnsEditor = editor
	routes.dns = Decision{DNS: dnsPool, Info: outbound.Info{Name: dnsName, Type: dnsType}, RuleID: "dns-hijack"}
	if dnsPool.UsesSource() {
		routes.fallback.Resolver = dnsPool
		for i := range routes.routes {
			routes.routes[i].decision.Resolver = dnsPool
		}
	}
	return routes, nil
}
