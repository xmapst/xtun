// Package dns 负责 DNS 请求转发和可配置的上游选取。
package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wire "github.com/miekg/dns"
)

// Strategy 决定一次 DNS 查询如何选择上游服务器。
type Strategy string

const (
	// Failover 按配置顺序尝试上游。
	Failover Strategy = "failover"
	// RoundRobin 轮换每次查询的首选上游。
	RoundRobin Strategy = "round-robin"
	// Parallel 并发查询各上游，优先返回最先完成的完整应答。
	Parallel Strategy = "parallel"

	queryLimit = 5 * time.Second
	tryLimit   = 1500 * time.Millisecond
)

// Pool 按查询选取上游，多个并发会话可共用。
type Pool struct {
	dialer   *net.Dialer
	servers  []netip.AddrPort
	strategy Strategy
	next     atomic.Uint64
	cache    *answerCache
	fallback *Pool
	routes   []Route
}

// Route 根据名称后缀和查询类型选择解析池。空后缀或零类型匹配任意对应字段。
type Route struct {
	Suffix   string
	Type     uint16
	Upstream *Pool
}

// WithRoutes 返回按规则顺序选取解析池的解析器。
func (p *Pool) WithRoutes(routes []Route) *Pool {
	if len(routes) == 0 {
		return p
	}
	return &Pool{dialer: p.dialer, fallback: p, routes: routes}
}

func (p *Pool) selectPool(question wire.Question) *Pool {
	if p.fallback == nil {
		return p
	}
	for _, route := range p.routes {
		if (route.Type == 0 || route.Type == question.Qtype) &&
			(route.Suffix == "" || wire.IsSubDomain(route.Suffix, question.Name)) {
			return route.Upstream
		}
	}
	return p.fallback
}

// Dialer 复用底层拨号器，用 Pool 处理 Go 解析器的 DNS 报文。
func (p *Pool) Dialer() *net.Dialer {
	dialer := *p.dialer
	dialer.Resolver = &net.Resolver{PreferGo: true, Dial: p.resolverConn}
	return &dialer
}

func (p *Pool) resolverConn(ctx context.Context, network, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		stop := context.AfterFunc(ctx, func() { _ = server.Close() })
		defer stop()
		// Go 解析器将 net.Pipe 视为字节流，使用 DNS 的 TCP 长度前缀。
		framed := &wire.Conn{Conn: server}
		request, err := framed.ReadMsgHeader(nil)
		if err == nil {
			response, err := p.exchange(ctx, network, request, nil)
			if err == nil {
				_, _ = framed.Write(response)
			}
		}
	}()
	return client, nil
}

// Serve 处理透明会话中的 DNS 查询，wrap 可为上游套接字添加计数。
func (p *Pool) Serve(ctx context.Context, network string, client net.Conn, wrap func(net.Conn) net.Conn) error {
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	buf := make([]byte, wire.MaxMsgSize)
	for ctx.Err() == nil {
		_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := p.readDNS(client, network, buf)
		if err != nil {
			var timeout net.Error
			if ctx.Err() != nil || errors.Is(err, io.EOF) || (errors.As(err, &timeout) && timeout.Timeout()) {
				return nil
			}
			return err
		}
		response, err := p.exchange(ctx, network, buf[:n], wrap)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if network == "udp" {
				continue
			}
			return err
		}
		_ = client.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := p.writeDNS(client, network, response); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pool) exchange(ctx context.Context, network string, request []byte, wrap func(net.Conn) net.Conn) ([]byte, error) {
	var query wire.Msg
	if err := query.Unpack(request); err != nil || query.Response || query.Opcode != wire.OpcodeQuery || len(query.Question) != 1 {
		return nil, errors.New("无效的 DNS 查询")
	}
	ctx, cancel := context.WithTimeout(ctx, queryLimit)
	defer cancel()
	pool := p.selectPool(query.Question[0])
	resolve := func() reply {
		return pool.resolve(ctx, network, request, &query, wrap)
	}
	var response []byte
	if pool.cache != nil && len(request) <= wire.MinMsgSize && cacheableQuery(&query) {
		// 缓存键包含传输协议和事务 ID 之外的请求字节，保留标志和域名大小写。
		key := network + ":" + string(request[2:])
		response = pool.cache.exchange(ctx, key, query.Id, resolve)
	} else {
		response = resolve().data
	}
	if response == nil {
		return new(wire.Msg).SetRcode(&query, wire.RcodeServerFailure).Pack()
	}
	if network == "udp" {
		return fitUDP(response, &query)
	}
	return response, nil
}

type reply struct {
	data []byte
	msg  *wire.Msg
}

func (r reply) complete() bool { return r.msg != nil && !r.msg.Truncated }

func (p *Pool) resolve(ctx context.Context, network string, request []byte, query *wire.Msg, wrap func(net.Conn) net.Conn) reply {
	if p.strategy == Parallel && len(p.servers) > 1 {
		return p.parallel(ctx, network, request, query, wrap)
	}
	start := 0
	if p.strategy == RoundRobin && len(p.servers) > 1 {
		start = int((p.next.Add(1) - 1) % uint64(len(p.servers)))
	}
	deadline, _ := ctx.Deadline()
	var truncated reply
	for i := range p.servers {
		timeout := min(tryLimit, time.Until(deadline)/time.Duration(len(p.servers)-i))
		attempt, done := context.WithTimeout(ctx, timeout)
		response := p.try(attempt, network, p.servers[(start+i)%len(p.servers)], request, query, wrap)
		done()
		if response.complete() {
			return response
		}
		if truncated.data == nil {
			truncated = response
		}
		if ctx.Err() != nil {
			break
		}
	}
	return truncated
}

func (p *Pool) parallel(ctx context.Context, network string, request []byte, query *wire.Msg, wrap func(net.Conn) net.Conn) reply {
	ctx, cancel := context.WithTimeout(ctx, tryLimit)
	var attempts sync.WaitGroup
	defer func() {
		cancel()
		attempts.Wait()
	}()
	results := make(chan reply, len(p.servers))
	for _, server := range p.servers {
		attempts.Go(func() { results <- p.try(ctx, network, server, request, query, wrap) })
	}
	var truncated reply
	for range p.servers {
		response := <-results
		if response.complete() {
			return response
		}
		if truncated.data == nil {
			truncated = response
		}
	}
	return truncated
}

func (p *Pool) try(ctx context.Context, network string, server netip.AddrPort, request []byte, query *wire.Msg, wrap func(net.Conn) net.Conn) reply {
	response := p.exchangeServer(ctx, network, server, request, query, wrap)
	if network == "udp" && response.msg != nil && response.msg.Truncated && !signedMessage(query) && !signedMessage(response.msg) {
		if tcp := p.exchangeServer(ctx, "tcp", server, request, query, wrap); tcp.complete() {
			return tcp
		}
	}
	return response
}

func (p *Pool) exchangeServer(ctx context.Context, network string, server netip.AddrPort, request []byte, query *wire.Msg, wrap func(net.Conn) net.Conn) reply {
	conn, err := p.dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return reply{}
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var stream net.Conn = conn
	if wrap != nil {
		stream = wrap(conn)
	}
	if err := p.writeDNS(stream, network, request); err != nil {
		return reply{}
	}
	size := wire.MaxMsgSize
	if network == "udp" {
		size = max(wire.DefaultMsgSize, udpSize(query))
	}
	buf := make([]byte, size)
	for {
		n, err := p.readDNS(stream, network, buf)
		if err != nil {
			return reply{}
		}
		var response wire.Msg
		if response.Unpack(buf[:n]) != nil || !p.matches(query, &response) {
			if network == "udp" {
				continue
			}
			return reply{}
		}
		switch response.Rcode {
		case wire.RcodeServerFailure, wire.RcodeRefused, wire.RcodeNotImplemented, wire.RcodeFormatError:
			return reply{}
		}
		return reply{data: buf[:n], msg: &response}
	}
}

func (p *Pool) matches(query, response *wire.Msg) bool {
	if !response.Response || response.Id != query.Id || response.Opcode != query.Opcode || len(response.Question) != 1 {
		return false
	}
	want, got := query.Question[0], response.Question[0]
	return want.Qtype == got.Qtype && want.Qclass == got.Qclass && strings.EqualFold(want.Name, got.Name)
}

func (p *Pool) readDNS(conn net.Conn, network string, buf []byte) (int, error) {
	if network == "udp" {
		return conn.Read(buf)
	}
	return (&wire.Conn{Conn: conn}).Read(buf)
}

func (p *Pool) writeDNS(conn net.Conn, network string, buf []byte) error {
	if network == "udp" {
		n, err := conn.Write(buf)
		if err == nil && n != len(buf) {
			err = io.ErrShortWrite
		}
		return err
	}
	_, err := (&wire.Conn{Conn: conn}).Write(buf)
	return err
}

// NewPool 创建解析池。cacheSize 为 0 时关闭缓存。
func NewPool(dialer *net.Dialer, servers []netip.AddrPort, strategy Strategy, cacheSize int) *Pool {
	p := &Pool{dialer: dialer, servers: servers, strategy: strategy}
	if cacheSize > 0 {
		p.cache = newAnswerCache(cacheSize)
	}
	return p
}

func udpSize(query *wire.Msg) int {
	const maxUDPPayload = 65507
	if opt := query.IsEdns0(); opt != nil {
		return min(maxUDPPayload, max(wire.MinMsgSize, int(opt.UDPSize())))
	}
	return wire.MinMsgSize
}

func fitUDP(data []byte, query *wire.Msg) ([]byte, error) {
	size := udpSize(query)
	if len(data) <= size {
		return data, nil
	}
	var response wire.Msg
	if err := response.Unpack(data); err != nil {
		return nil, err
	}
	if !signedMessage(&response) {
		response.Truncate(size)
		packed, err := response.Pack()
		if err == nil && len(packed) <= size {
			return packed, nil
		}
	}
	// 较大的 OPT 选项或签名可能在截断后仍超长。此时发送简短的 TC 应答，提示客户端用 TCP 重试。
	truncated := &wire.Msg{MsgHdr: response.MsgHdr, Question: query.Question}
	truncated.Truncated = true
	if opt := response.IsEdns0(); opt != nil {
		header := *opt
		header.Option = nil
		truncated.Extra = []wire.RR{&header}
	}
	return truncated.Pack()
}

func signedMessage(msg *wire.Msg) bool {
	if msg.IsTsig() != nil {
		return true
	}
	for _, rr := range msg.Extra {
		if sig, ok := rr.(*wire.SIG); ok && sig.TypeCovered == 0 {
			return true
		}
	}
	return false
}
