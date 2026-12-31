package outbound

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/xmapst/xtun/internal/config"
	"github.com/xmapst/xtun/internal/network/dialer"
)

// PoolType 表示路由选中了出站池，实际成员在拨号成功后确定。
const PoolType = "pool"

type member struct {
	info Info
	dial Outbound
}

type candidates struct {
	members []member
	next    atomic.Uint64
}

// Pool 对每条新会话选择一次出站，TCP、UDP 和 ICMP 分别轮询。
type Pool struct {
	name           string
	strategy       string
	tcp, udp, icmp candidates
}

// NewPool 只允许引用具体出站，避免嵌套造成递归拨号或并发放大。
func NewPool(config config.OutboundPool, outbounds map[string]Outbound) (*Pool, error) {
	switch config.Strategy {
	case "failover", "round-robin", "parallel":
	default:
		return nil, fmt.Errorf("未知选取策略 %q", config.Strategy)
	}
	if len(config.Members) == 0 || len(config.Members) > 8 {
		return nil, errors.New("需要 1 到 8 个成员")
	}
	p := &Pool{name: config.Name, strategy: config.Strategy}
	seen := make(map[string]bool, len(config.Members))
	for _, name := range config.Members {
		dial := outbounds[name]
		if dial == nil {
			return nil, fmt.Errorf("未定义的出站成员 %q", name)
		}
		info := dial.Info()
		if info.Type != DirectType && info.Type != "socks5" && info.Type != "http" {
			return nil, fmt.Errorf("成员 %q 必须是直连、HTTP 或 SOCKS5 出站", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("成员 %q 重复", name)
		}
		seen[name] = true
		info.Name, info.Pool = name, p.name
		m := member{info: info, dial: dial}
		p.tcp.members = append(p.tcp.members, m)
		if info.Type == DirectType {
			p.icmp.members = append(p.icmp.members, m)
		}
		if info.Type != "http" {
			p.udp.members = append(p.udp.members, m)
		}
	}
	return p, nil
}

// Info 用于路由试算，不拨号也不推进轮询。
func (p *Pool) Info() Info { return Info{Name: p.name, Type: PoolType} }

// SupportsUDP 判断池中是否有能转发 UDP 的成员。
func (p *Pool) SupportsUDP() bool { return len(p.udp.members) > 0 }

// SupportsICMP 只有直连成员能够发送原始 ICMP 报文。
func (p *Pool) SupportsICMP() bool { return len(p.icmp.members) > 0 }

// ICMPMembers 返回本次回显请求的候选顺序。仅实际发送时推进独立的轮询游标。
func (p *Pool) ICMPMembers() (members []Info, parallel bool) {
	group := &p.icmp
	start := group.start(p.strategy)
	for i := range group.members {
		members = append(members, group.members[(start+i)%len(group.members)].info)
	}
	return members, p.strategy == "parallel"
}

func (group *candidates) start(strategy string) int {
	if strategy == "round-robin" && len(group.members) > 1 {
		return int((group.next.Add(1) - 1) % uint64(len(group.members)))
	}
	return 0
}

func (m *member) connect(ctx context.Context, network, address string) (Connection, error) {
	conn, err := m.dial.DialContext(ctx, network, address)
	if err == nil && ctx.Err() != nil {
		_ = conn.Conn.Close()
		err = ctx.Err()
	}
	if err != nil {
		return Connection{}, fmt.Errorf("%s: %w", m.info.Name, err)
	}
	conn.Member = &m.info
	return conn, nil
}

// DialContext 只在建连阶段重试，成功后原样返回底层连接以保留 UDP 批量转发等能力。
func (p *Pool) DialContext(ctx context.Context, network, address string) (Connection, error) {
	if err := ctx.Err(); err != nil {
		return Connection{}, err
	}
	group := &p.tcp
	switch network {
	case "udp":
		group = &p.udp
	case "tcp":
	default:
		return Connection{}, ErrUnsupportedNetwork
	}
	members := group.members
	switch len(members) {
	case 0:
		return Connection{}, ErrUnsupportedNetwork
	case 1:
		return members[0].connect(ctx, network, address)
	}

	ctx, cancel := context.WithTimeout(ctx, dialer.DefaultTimeout)
	defer cancel()
	if p.strategy == "parallel" {
		return raceMembers(ctx, network, address, members)
	}
	start := group.start(p.strategy)
	deadline, _ := ctx.Deadline()
	var failures []error
	for i := range members {
		// 为剩余成员预留建连时间，快速失败时把未用完的时间留给下一次尝试。
		remaining := time.Until(deadline) / time.Duration(len(members)-i)
		attempt, stop := context.WithTimeout(ctx, remaining)
		conn, err := members[(start+i)%len(members)].connect(attempt, network, address)
		stop()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return Connection{}, ctx.Err()
		}
		failures = append(failures, err)
	}
	return Connection{}, errors.Join(failures...)
}

// 无缓冲交接保证只移交一个成功连接。返回后取消其余拨号，晚到的连接由各自的协程关闭。
func raceMembers(ctx context.Context, network, address string, members []member) (Connection, error) {
	type result struct {
		conn Connection
		err  error
	}
	results := make(chan result)
	for i := range members {
		go func() {
			conn, err := members[i].connect(ctx, network, address)
			select {
			case results <- result{conn, err}:
			case <-ctx.Done():
				if conn.Conn != nil {
					_ = conn.Conn.Close()
				}
			}
		}()
	}
	var failures []error
	for range members {
		select {
		case <-ctx.Done():
			return Connection{}, ctx.Err()
		case r := <-results:
			if r.err == nil {
				return r.conn, nil
			}
			failures = append(failures, r.err)
		}
	}
	return Connection{}, errors.Join(failures...)
}
