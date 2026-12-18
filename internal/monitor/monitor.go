// Package monitor 管理进程内的活动会话、近期历史和转发统计。
package monitor

import (
	"context"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmapst/xtun/internal/inbound"
)

type counters struct {
	upload, download atomic.Int64
}

// Connection 记录单条会话的地址、流量和起止时间。活跃会话的 Closed 为空。
type Connection struct {
	ID          uint64     `json:"id"`
	Network     string     `json:"network"`
	Protocol    string     `json:"protocol"`
	Source      string     `json:"source"`
	Destination string     `json:"destination"`
	Started     time.Time  `json:"started"`
	Closed      *time.Time `json:"closed,omitempty"`
	Upload      int64      `json:"upload"`
	Download    int64      `json:"download"`
}

// Snapshot 包含统计起始时间、累计流量和本次查询的连接列表。
type Snapshot struct {
	Started     time.Time    `json:"started"`
	Upload      int64        `json:"upload"`
	Download    int64        `json:"download"`
	Connections []Connection `json:"connections"`
}

// Manager 管理活跃会话、关闭历史、流量统计和日志缓存。
type Manager struct {
	started time.Time
	total   counters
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
	cancel  context.CancelFunc
}

// New 创建会话管理器并记录统计起始时间。
func New() *Manager {
	return &Manager{started: time.Now(), active: make(map[uint64]*Session)}
}

// Track 在拨号前登记会话，返回可由管理端取消的上下文和统计对象。
func (m *Manager) Track(ctx context.Context, network string, meta inbound.Metadata) (context.Context, *Session) {
	ctx, cancel := context.WithCancel(ctx)
	s := &Session{manager: m, cancel: cancel, info: Connection{
		ID: meta.TraceID, Network: network, Protocol: meta.Protocol, Source: meta.Source.String(), Destination: meta.Destination, Started: time.Now(),
	}}
	m.mu.Lock()
	m.active[s.info.ID] = s
	m.mu.Unlock()
	return ctx, s
}

func (s *Session) snapshot() Connection {
	c := s.info
	c.Upload = s.traffic.upload.Load()
	c.Download = s.traffic.download.Load()
	return c
}

// Stats returns the bytes transferred by this session so far.
func (s *Session) Stats() (upload, download int64) {
	return s.traffic.upload.Load(), s.traffic.download.Load()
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
	return Snapshot{m.started, m.total.upload.Load(), m.total.download.Load(), list}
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

type countedConn struct {
	net.Conn
	session *Session
}

// Count 包装出站连接，将写入和读取的字节分别计入上传和下载流量。
func (s *Session) Count(c net.Conn) net.Conn {
	return &countedConn{Conn: c, session: s}
}

// Read 将出站连接实际读取的字节计入下载流量。
func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.session.traffic.download.Add(int64(n))
	c.session.manager.total.download.Add(int64(n))
	return n, err
}

// Write 将出站连接实际写入的字节计入上传流量。
func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.session.traffic.upload.Add(int64(n))
	c.session.manager.total.upload.Add(int64(n))
	return n, err
}

// CloseWrite 关闭写方向。底层连接不支持半关闭时关闭整个连接。
func (c *countedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

// Totals 依次返回累计上传和下载的字节数。
func (m *Manager) Totals() (int64, int64) {
	return m.total.upload.Load(), m.total.download.Load()
}
