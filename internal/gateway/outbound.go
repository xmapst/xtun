package gateway

import (
	"errors"
	"net/url"

	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/outbound/http"
	"github.com/xmapst/xtun/internal/outbound/socks5"
)

func newUpstream(u *url.URL, dialer outbound.Dialer, check outbound.CheckDestination) (outbound.Outbound, error) {
	if u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("无效的上游地址，需要 http://host:port 或 socks5://host:port")
	}
	switch u.Scheme {
	case "http":
		return http.New(dialer, check, u.Host, u.User)
	case "socks5":
		return socks5.New(dialer, check, u.Host, u.User)
	default:
		return nil, errors.New("上游类型须为 http 或 socks5")
	}
}
