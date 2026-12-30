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

type Strategy string

const (
	Failover   Strategy = "failover"
	RoundRobin Strategy = "round-robin"
	Parallel   Strategy = "parallel"
	queryLimit          = 5 * time.Second
	tryLimit            = 1500 * time.Millisecond
)

// Pool 按查询选取上游，多个并发会话可共用。
type Pool struct {
	dialer   *net.Dialer
	servers  []netip.AddrPort
	strategy Strategy
	next     atomic.Uint64
}

func NewPool(dialer *net.Dialer, servers []netip.AddrPort, strategy Strategy) *Pool {
	return &Pool{dialer: dialer, servers: servers, strategy: strategy}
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
	var response []byte
	if p.strategy == Parallel && len(p.servers) > 1 {
		response = p.parallel(ctx, network, request, &query, wrap)
	} else {
		start := 0
		if p.strategy == RoundRobin && len(p.servers) > 1 {
			start = int((p.next.Add(1) - 1) % uint64(len(p.servers)))
		}
		deadline, _ := ctx.Deadline()
		for i := range p.servers {
			timeout := min(tryLimit, time.Until(deadline)/time.Duration(len(p.servers)-i))
			attempt, done := context.WithTimeout(ctx, timeout)
			response = p.try(attempt, network, p.servers[(start+i)%len(p.servers)], request, &query, wrap)
			done()
			if response != nil || ctx.Err() != nil {
				break
			}
		}
	}
	if response != nil {
		return response, nil
	}
	return new(wire.Msg).SetRcode(&query, wire.RcodeServerFailure).Pack()
}

func (p *Pool) parallel(ctx context.Context, network string, request []byte, query *wire.Msg, wrap func(net.Conn) net.Conn) []byte {
	ctx, cancel := context.WithTimeout(ctx, tryLimit)
	var attempts sync.WaitGroup
	defer func() {
		cancel()
		attempts.Wait()
	}()
	results := make(chan []byte, len(p.servers))
	for _, server := range p.servers {
		attempts.Go(func() { results <- p.try(ctx, network, server, request, query, wrap) })
	}
	for range p.servers {
		if result := <-results; result != nil {
			return result
		}
	}
	return nil
}

func (p *Pool) try(ctx context.Context, network string, server netip.AddrPort, request []byte, query *wire.Msg, wrap func(net.Conn) net.Conn) []byte {
	conn, err := p.dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return nil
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
		return nil
	}
	size := wire.MaxMsgSize
	if network == "udp" {
		size = wire.MinMsgSize
		if opt := query.IsEdns0(); opt != nil {
			size = max(size, int(opt.UDPSize()))
		}
	}
	buf := make([]byte, size)
	for {
		n, err := p.readDNS(stream, network, buf)
		if err != nil {
			return nil
		}
		var response wire.Msg
		if response.Unpack(buf[:n]) != nil || !p.matches(query, &response) {
			if network == "udp" {
				continue
			}
			return nil
		}
		switch response.Rcode {
		case wire.RcodeServerFailure, wire.RcodeRefused, wire.RcodeNotImplemented, wire.RcodeFormatError:
			return nil
		}
		return buf[:n]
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
