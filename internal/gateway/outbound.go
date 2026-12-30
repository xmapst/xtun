package gateway

import (
	"errors"
	"net/url"

	"github.com/xmapst/xtun/internal/network/dialer"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"github.com/xmapst/xtun/internal/proxy/outbound/http"
	"github.com/xmapst/xtun/internal/proxy/outbound/socks5"
)

func newUpstream(u *url.URL, connector dialer.Connector, check dialer.CheckDestination) (outbound.Outbound, error) {
	if u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("无效的上游地址，需要 http://host:port 或 socks5://host:port")
	}
	switch u.Scheme {
	case "http":
		return http.New(connector, check, u.Host, u.User)
	case "socks5":
		return socks5.New(connector, check, u.Host, u.User)
	default:
		return nil, errors.New("上游类型须为 http 或 socks5")
	}
}
