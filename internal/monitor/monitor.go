// Package monitor 管理进程内的活动会话、近期历史和转发统计。
package monitor

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
)

// Connection 记录单条会话的地址、流量和起止时间。活跃会话的 Closed 为空。
type Connection struct {
	ID            uint64     `json:"id"`
	Network       string     `json:"network"`
	Protocol      string     `json:"protocol"`
	Entry         string     `json:"entry"`
	Path          string     `json:"path"`
	Source        string     `json:"source"`
	ProxyPeer     string     `json:"proxy_peer,omitempty"`
	AssociationID uint64     `json:"association_id,omitempty"`
	Destination   string     `json:"destination"`
	Remote        string     `json:"remote,omitempty"`
	Started       time.Time  `json:"started"`
	Closed        *time.Time `json:"closed,omitempty"`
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
	totals  [pathCount]counters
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
	path    proxyPath
	cancel  context.CancelFunc
}

// New 创建会话管理器并记录统计起始时间。
func New() *Manager {
	return &Manager{started: time.Now(), active: make(map[uint64]*Session)}
}

// Track 在拨号前登记会话，返回可由管理端取消的上下文和统计对象。
func (m *Manager) Track(ctx context.Context, network string, meta inbound.Metadata) (context.Context, *Session) {
	ctx, cancel := context.WithCancel(ctx)
	path := mixed
	entry := "mixed"
	if meta.Entry == "tun" {
		path, entry = tun, "tun"
	} else if meta.Proxied {
		path = mixedProxy
	}
	info := Connection{
		ID: meta.TraceID, Network: network, Protocol: meta.Protocol, Entry: entry, Path: path.String(),
		Source: meta.Source.String(), Destination: meta.Destination, AssociationID: meta.AssociationID, Started: time.Now(),
	}
	if path == mixedProxy && meta.Peer.IsValid() {
		info.ProxyPeer = meta.Peer.String()
	}
	s := &Session{manager: m, cancel: cancel, path: path, info: info}
	m.mu.Lock()
	m.active[s.info.ID] = s
	m.mu.Unlock()
	return ctx, s
}

func (s *Session) snapshot() Connection {
	c := s.info
	c.TrafficSummary = s.traffic.load().summary()
	return c
}

// SetRemote 保存拨号器实际连接的对端地址。
func (s *Session) SetRemote(addr net.Addr) {
	s.manager.mu.Lock()
	s.info.Remote = addr.String()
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

// Snapshot 按会话 ID 降序返回活跃连接，history 为真时包含最近关闭的连接。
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
