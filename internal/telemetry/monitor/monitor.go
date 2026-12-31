// Package monitor 管理进程内的活动会话、近期历史和转发统计。
package monitor

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/xmapst/xtun/internal/proxy/inbound"
	"github.com/xmapst/xtun/internal/proxy/outbound"
)

// Connection 记录单条会话的地址、流量和起止时间。活跃会话的 Closed 为 nil。
type Connection struct {
	ID              uint64        `json:"id"`
	Network         string        `json:"network"`
	Protocol        string        `json:"protocol"`
	Entry           string        `json:"entry"`
	Path            string        `json:"path"`
	TopologyPath    string        `json:"topology_path"`
	RuleID          string        `json:"rule_id"`
	RouteRevision   uint64        `json:"route_revision"`
	Source          string        `json:"source"`
	ProxyPeer       string        `json:"proxy_peer,omitempty"`
	AssociationID   uint64        `json:"association_id,omitempty"`
	Destination     string        `json:"destination"`
	SniffedProtocol string        `json:"sniffed_protocol,omitempty"`
	TargetDomain    string        `json:"target_domain,omitempty"`
	Remote          string        `json:"remote,omitempty"`
	OutboundLocal   string        `json:"outbound_local,omitempty"`
	DialError       string        `json:"dial_error,omitempty"`
	Outbound        outbound.Info `json:"outbound"`
	UpstreamPeer    string        `json:"upstream_peer,omitempty"`
	Started         time.Time     `json:"started"`
	Closed          *time.Time    `json:"closed,omitempty"`
	TrafficSummary
}

// Snapshot 包含统计起始时间、累计流量和本次查询的连接列表。
type Snapshot struct {
	Started     time.Time    `json:"started"`
	Connections []Connection `json:"connections"`
	TrafficSummary
}

// Manager 管理活跃会话、关闭历史、流量统计和日志缓存。
type Manager struct {
	started time.Time
	paths   map[pathKey]*counters
	mu      sync.Mutex
	active  map[uint64]*Session
	history [256]Connection
	next    int
	Logs    LogBuffer
}

// Session 持有单条会话的流量计数器和取消函数。
type Session struct {
	manager *Manager
	info    Connection
	traffic counters
	entry   proxyPath
	path    *counters
	cancel  context.CancelFunc
}

// Track 在拨号前登记会话，返回可由管理端取消的上下文和统计对象。
func (m *Manager) Track(ctx context.Context, network string, meta inbound.Metadata, egress outbound.Info, ruleID string, revision uint64) (context.Context, *Session) {
	ctx, cancel := context.WithCancel(ctx)
	path := mixed
	entry := "mixed"
	if meta.Entry == "tun" {
		path, entry = tun, "tun"
	} else if meta.Proxied {
		path = mixedProxy
	}
	key := pathKey{entry: path, outbound: egress}
	info := Connection{
		ID: meta.TraceID, Network: network, Protocol: meta.Protocol, Entry: entry, Path: path.String(),
		TopologyPath: key.id(), RuleID: ruleID, RouteRevision: revision,
		Source: meta.Source.String(), Destination: meta.Destination, TargetDomain: meta.Domain, SniffedProtocol: meta.SniffedProtocol,
		AssociationID: meta.AssociationID, Started: time.Now(), Outbound: egress,
	}
	if path == mixedProxy && meta.Peer.IsValid() {
		info.ProxyPeer = meta.Peer.String()
	}
	m.mu.Lock()
	s := &Session{manager: m, cancel: cancel, entry: path, path: m.pathCounters(key), info: info}
	m.active[s.info.ID] = s
	m.mu.Unlock()
	return ctx, s
}

// pathCounters 在持有 m.mu 时取得路径计数器。
func (m *Manager) pathCounters(key pathKey) *counters {
	counts := m.paths[key]
	if counts == nil {
		counts = new(counters)
		m.paths[key] = counts
	}
	return counts
}

func (s *Session) snapshot() Connection {
	c := s.info
	c.TrafficSummary = s.traffic.load().summary()
	return c
}

// SetRemote 在开始双向转发前登记实际出口和对端。此时只有入站握手可能已计入流量。
func (s *Session) SetRemote(target, local, peer net.Addr, member *outbound.Info) {
	s.manager.mu.Lock()
	if local != nil {
		s.info.OutboundLocal = local.String()
	}
	if member != nil {
		key := pathKey{entry: s.entry, outbound: *member}
		s.info.Outbound = *member
		s.info.TopologyPath = key.id()
		n := s.traffic[inboundRX].Load()
		s.path[inboundRX].Add(-n)
		s.path = s.manager.pathCounters(key)
		s.path[inboundRX].Add(n)
	}
	if target != nil {
		s.info.Remote = target.String()
	} else if peer != nil {
		s.info.UpstreamPeer = peer.String()
	}
	s.manager.mu.Unlock()
}

// DialFailed 在连接历史中保留拨号失败原因，独立于日志采样和滚动。
func (s *Session) DialFailed(err error) {
	s.manager.mu.Lock()
	s.info.DialError = err.Error()
	s.manager.mu.Unlock()
}

// Finish 结束会话并将最终统计写入关闭历史。每个会话应调用一次。
func (s *Session) Finish() {
	s.cancel()
	m := s.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.active, s.info.ID)
	c := s.snapshot()
	now := time.Now()
	c.Closed = &now
	m.history[m.next] = c
	m.next = (m.next + 1) % len(m.history)
}

// Snapshot 按会话 ID 降序返回连接。history 为真时包含活跃和最近关闭的连接。
func (m *Manager) Snapshot(history bool) Snapshot {
	m.mu.Lock()
	list := make([]Connection, 0, len(m.active))
	for _, s := range m.active {
		list = append(list, s.snapshot())
	}
	if history {
		for _, c := range m.history {
			if c.Closed != nil {
				list = append(list, c)
			}
		}
	}
	m.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return Snapshot{Started: m.started, Connections: list, TrafficSummary: m.Totals()}
}

// Disconnect 取消指定会话并返回匹配数量。id 为 0 时取消当前全部活跃会话。
func (m *Manager) Disconnect(id uint64) int {
	var cancels []context.CancelFunc
	m.mu.Lock()
	for key, s := range m.active {
		if id == 0 || id == key {
			cancels = append(cancels, s.cancel)
		}
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
}

// New 创建会话管理器并记录统计起始时间。
func New() *Manager {
	m := &Manager{started: time.Now(), active: make(map[uint64]*Session), paths: make(map[pathKey]*counters)}
	for entry := range pathCount {
		m.paths[pathKey{entry: entry, outbound: outbound.Info{Name: outbound.DirectName, Type: outbound.DirectType}}] = new(counters)
	}
	return m
}
