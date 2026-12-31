package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	wire "github.com/miekg/dns"
)

// Host 将完整域名或通配后缀绑定到多个地址或一个 CNAME 目标。
type Host struct {
	Name      string
	Addresses []netip.Addr
	Target    string
}

// HostTable 保存已校验的精确绑定和通配绑定。
type HostTable struct {
	exact     map[string]Host
	wildcards map[string]Host
}

// CompileHosts 构建绑定表并校验重定向链。
func CompileHosts(hosts []Host) (HostTable, error) {
	if len(hosts) == 0 {
		return HostTable{}, nil
	}
	table := HostTable{exact: make(map[string]Host), wildcards: make(map[string]Host)}
	for _, host := range hosts {
		if suffix, ok := strings.CutPrefix(host.Name, "*."); ok {
			table.wildcards[suffix] = host
		} else {
			table.exact[host.Name] = host
		}
	}
	if err := table.validate(hosts); err != nil {
		return HostTable{}, err
	}
	return table, nil
}

func (table HostTable) lookup(name string) (Host, bool) {
	name = strings.ToLower(wire.Fqdn(name))
	if host, ok := table.exact[name]; ok {
		return host, true
	}
	if len(table.wildcards) != 0 {
		for next, end := wire.NextLabel(name, 0); !end; next, end = wire.NextLabel(name, next) {
			if host, ok := table.wildcards[name[next:]]; ok {
				return host, true
			}
		}
	}
	return Host{}, false
}

// validate 按配置顺序检查重定向链中的环路和深度。
func (table HostTable) validate(hosts []Host) error {
	for _, host := range hosts {
		visited := make(map[string]struct{})
		for current := host; current.Target != ""; {
			if _, exists := visited[current.Name]; exists {
				return fmt.Errorf("Hosts %q 的重定向存在环路", host.Name)
			}
			visited[current.Name] = struct{}{}
			if len(visited) > maxHostAliases {
				return fmt.Errorf("Hosts %q 的重定向最多经过 %d 个域名", host.Name, maxHostAliases)
			}
			current, _ = table.lookup(current.Target)
		}
	}
	return nil
}

const maxHostAliases = 16

func (p *Pool) hostReply(ctx context.Context, network string, source netip.Addr, query *wire.Msg, binding Host, wrap func(net.Conn) net.Conn) ([]byte, error) {
	response := new(wire.Msg).SetReply(query)
	response.RecursionAvailable = true
	response.Compress = true
	if signedMessage(query) {
		response.Rcode = wire.RcodeNotImplemented
		return response.Pack()
	}
	question := query.Question[0]
	for binding.Target != "" {
		if len(response.Answer) >= maxHostAliases {
			return new(wire.Msg).SetRcode(query, wire.RcodeServerFailure).Pack()
		}
		response.Answer = append(response.Answer, &wire.CNAME{
			Hdr:    wire.RR_Header{Name: question.Name, Rrtype: wire.TypeCNAME, Class: question.Qclass},
			Target: binding.Target,
		})
		if question.Qtype == wire.TypeCNAME {
			return response.Pack()
		}
		question.Name = binding.Target
		target, ok := p.hosts.lookup(binding.Target)
		if !ok {
			redirected := query.Copy()
			redirected.Question[0] = question
			request, err := redirected.Pack()
			if err != nil {
				return nil, err
			}
			data, err := p.upstreamReply(ctx, network, source, request, redirected, wrap)
			if err != nil {
				return nil, err
			}
			var upstream wire.Msg
			if err := upstream.Unpack(data); err != nil {
				return nil, err
			}
			response.Rcode, response.Truncated = upstream.Rcode, upstream.Truncated
			response.Answer = append(response.Answer, upstream.Answer...)
			response.Ns, response.Extra = upstream.Ns, upstream.Extra
			response.Truncate(wire.MaxMsgSize)
			return response.Pack()
		}
		binding = target
	}
	response.Answer = append(response.Answer, hostAddresses(question, binding.Addresses)...)
	response.Truncate(wire.MaxMsgSize)
	return response.Pack()
}

func hostAddresses(question wire.Question, addresses []netip.Addr) []wire.RR {
	header := wire.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: question.Qclass}
	var records []wire.RR
	for _, address := range addresses {
		switch {
		case question.Qtype == wire.TypeA && address.Is4():
			records = append(records, &wire.A{Hdr: header, A: address.AsSlice()})
		case question.Qtype == wire.TypeAAAA && address.Is6():
			records = append(records, &wire.AAAA{Hdr: header, AAAA: address.AsSlice()})
		}
	}
	return records
}
