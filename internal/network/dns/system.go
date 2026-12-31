package dns

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"

	wire "github.com/miekg/dns"

	"github.com/xmapst/xtun/internal/network/dialer"
)

// NewSystemPool 使用系统配置的 DNS 服务器，通过内置直连出站发起查询。
func NewSystemPool(direct dialer.Connector) *Pool {
	return &Pool{resolver: &net.Resolver{PreferGo: true, Dial: direct.DialContext}}
}

var errUnsupportedSystemQuery = errors.New("系统解析器不支持此查询")

func (p *Pool) systemReply(ctx context.Context, query *wire.Msg) reply {
	response := new(wire.Msg).SetReply(query)
	response.RecursionAvailable = true
	if query.Question[0].Qclass != wire.ClassINET || signedMessage(query) {
		response.Rcode = wire.RcodeNotImplemented
	} else {
		records, err := p.systemRecords(ctx, query.Question[0])
		switch {
		case err == nil:
			response.Answer = records
		case errors.Is(err, errUnsupportedSystemQuery):
			response.Rcode = wire.RcodeNotImplemented
		default:
			var lookupError *net.DNSError
			if !errors.As(err, &lookupError) || !lookupError.IsNotFound {
				response.Rcode = wire.RcodeServerFailure
			}
			// net.Resolver 用 IsNotFound 同时表示域名不存在和指定类型无记录。
		}
	}
	response.Truncate(wire.MaxMsgSize)
	data, err := response.Pack()
	if err != nil {
		return reply{}
	}
	return reply{data: data, msg: response}
}

func (p *Pool) systemRecords(ctx context.Context, question wire.Question) ([]wire.RR, error) {
	// net.Resolver 只返回查找结果，因此生成的记录使用零 TTL。
	header := wire.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: question.Qclass}
	var records []wire.RR
	switch question.Qtype {
	case wire.TypeA, wire.TypeAAAA:
		family := "ip4"
		if question.Qtype == wire.TypeAAAA {
			family = "ip6"
		}
		addresses, err := p.resolver.LookupNetIP(ctx, family, question.Name)
		if err != nil {
			return nil, err
		}
		if question.Qtype == wire.TypeA {
			for i := range addresses {
				addresses[i] = addresses[i].Unmap()
			}
		}
		return hostAddresses(question, addresses), nil
	case wire.TypeCNAME:
		name, err := p.resolver.LookupCNAME(ctx, question.Name)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(question.Name, wire.Fqdn(name)) {
			records = append(records, &wire.CNAME{Hdr: header, Target: wire.Fqdn(name)})
		}
	case wire.TypeMX:
		addresses, err := p.resolver.LookupMX(ctx, question.Name)
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			records = append(records, &wire.MX{Hdr: header, Mx: wire.Fqdn(address.Host), Preference: address.Pref})
		}
	case wire.TypeNS:
		servers, err := p.resolver.LookupNS(ctx, question.Name)
		if err != nil {
			return nil, err
		}
		for _, server := range servers {
			records = append(records, &wire.NS{Hdr: header, Ns: wire.Fqdn(server.Host)})
		}
	case wire.TypePTR:
		address := systemPTRAddress(question.Name)
		if address == nil {
			return nil, errUnsupportedSystemQuery
		}
		names, err := p.resolver.LookupAddr(ctx, address.String())
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			records = append(records, &wire.PTR{Hdr: header, Ptr: wire.Fqdn(name)})
		}
	case wire.TypeSRV:
		_, services, err := p.resolver.LookupSRV(ctx, "", "", question.Name)
		if err != nil {
			return nil, err
		}
		for _, service := range services {
			records = append(records, &wire.SRV{Hdr: header, Target: wire.Fqdn(service.Target),
				Priority: service.Priority, Weight: service.Weight, Port: service.Port})
		}
	case wire.TypeTXT:
		values, err := p.resolver.LookupTXT(ctx, question.Name)
		if err != nil {
			return nil, err
		}
		for _, value := range values {
			const maxSegment = 255
			var segments []string
			for len(value) > maxSegment {
				segments = append(segments, value[:maxSegment])
				value = value[maxSegment:]
			}
			records = append(records, &wire.TXT{Hdr: header, Txt: append(segments, value)})
		}
	default:
		return nil, errUnsupportedSystemQuery
	}
	return records, nil
}

func systemPTRAddress(name string) net.IP {
	name = strings.ToLower(name)
	if name, ok := strings.CutSuffix(name, ".in-addr.arpa."); ok {
		labels := strings.Split(name, ".")
		if len(labels) != net.IPv4len {
			return nil
		}
		slices.Reverse(labels)
		return net.ParseIP(strings.Join(labels, "."))
	}
	if name, ok := strings.CutSuffix(name, ".ip6.arpa."); ok {
		labels := strings.Split(name, ".")
		if len(labels) != 2*net.IPv6len {
			return nil
		}
		for _, label := range labels {
			if len(label) != 1 {
				return nil
			}
		}
		slices.Reverse(labels)
		if address, err := hex.DecodeString(strings.Join(labels, "")); err == nil {
			return net.IP(address)
		}
	}
	return nil
}
