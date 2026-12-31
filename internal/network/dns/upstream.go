package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	wire "github.com/miekg/dns"
)

const dnsMediaType = "application/dns-message"

// Upstream 保存校验后的 DNS 端点和其独立的传输协议。
type Upstream struct {
	scheme  string
	host    string
	address string
	httpURL string
}

// ParseUpstream 读取协议 URI，纯 IP 地址使用与客户端相同的传输协议。
func ParseUpstream(value string) (Upstream, error) {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "://") {
		addr, err := netip.ParseAddrPort(value)
		if err != nil {
			ip, ipErr := netip.ParseAddr(value)
			if ipErr != nil {
				return Upstream{}, fmt.Errorf("需要 DNS 协议 URI 或单播 IP")
			}
			addr = netip.AddrPortFrom(ip, 53)
		}
		if addr.Port() == 0 || !unicast(addr.Addr()) {
			return Upstream{}, fmt.Errorf("需要单播 IP 和有效端口")
		}
		ip := addr.Addr().Unmap()
		return Upstream{host: ip.String(), address: netip.AddrPortFrom(ip, addr.Port()).String()}, nil
	}
	endpoint, err := url.Parse(value)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" || endpoint.Opaque != "" {
		return Upstream{}, fmt.Errorf("无效的 DNS URI")
	}
	port := 53
	switch endpoint.Scheme {
	case "tcp", "udp", "tcp+udp":
	case "tls":
		port = 853
	case "https":
		port = 443
	default:
		return Upstream{}, fmt.Errorf("不支持的 DNS 协议 %q", endpoint.Scheme)
	}
	if strings.HasSuffix(endpoint.Host, ":") {
		return Upstream{}, fmt.Errorf("DNS 端口不能为空")
	}
	if explicit := endpoint.Port(); explicit != "" {
		number, err := strconv.ParseUint(explicit, 10, 16)
		if err != nil || number == 0 {
			return Upstream{}, fmt.Errorf("DNS 端口无效")
		}
		port = int(number)
	}
	host := strings.ToLower(endpoint.Hostname())
	if ip, err := netip.ParseAddr(endpoint.Hostname()); err == nil {
		if !unicast(ip) {
			return Upstream{}, fmt.Errorf("需要单播 DNS 地址")
		}
		host = ip.Unmap().String()
	} else if _, valid := wire.IsDomainName(host); !valid || strings.ContainsFunc(host, func(char rune) bool {
		return !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '.' || char == '-')
	}) || host == "." {
		return Upstream{}, fmt.Errorf("无效的 DNS 主机名")
	}
	server := Upstream{scheme: endpoint.Scheme, host: host, address: net.JoinHostPort(host, strconv.Itoa(port))}
	if server.scheme == "https" {
		if endpoint.Path == "" {
			endpoint.Path = "/dns-query"
		}
		endpoint.Host = server.address
		server.httpURL = endpoint.String()
	} else if endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery {
		return Upstream{}, fmt.Errorf("仅 DoH 支持路径或查询参数")
	}
	return server, nil
}

// TCPOnly 为仅支持 TCP 的出站选择传输协议，显式要求 UDP 的端点不可改写。
func (server Upstream) TCPOnly() (Upstream, error) {
	switch server.scheme {
	case "udp":
		return Upstream{}, fmt.Errorf("出站仅支持 TCP，不能使用 udp://，请改用 tcp://、DoT 或 DoH")
	case "", "tcp+udp":
		server.scheme = "tcp"
	}
	return server, nil
}

func unicast(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func (p *Pool) exchangeHTTPS(ctx context.Context, server Upstream, request []byte, wrap func(net.Conn) net.Conn) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.httpURL, bytes.NewReader(request))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", dnsMediaType)
	req.Header.Set("Accept", dnsMediaType)
	transport := &http.Transport{
		TLSClientConfig:   server.tlsConfig(),
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return p.dial(ctx, network, address, wrap)
		},
	}
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || err != nil || media != dnsMediaType {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, wire.MaxMsgSize+1))
	if err != nil || len(data) > wire.MaxMsgSize {
		return nil
	}
	return data
}

func (server Upstream) tlsConfig() *tls.Config {
	name := strings.TrimSuffix(server.host, ".")
	if ip, err := netip.ParseAddr(name); err == nil {
		name = ip.WithZone("").String()
	}
	return &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
}

func (p *Pool) dial(ctx context.Context, network, address string, wrap func(net.Conn) net.Conn) (net.Conn, error) {
	conn, err := p.dialer.DialContext(ctx, network, address)
	if err == nil && wrap != nil {
		conn = wrap(conn)
	}
	return conn, err
}
