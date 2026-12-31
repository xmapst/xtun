package monitor

import (
	"io"
	"net"
	"sort"
	"sync/atomic"

	"github.com/xmapst/xtun/internal/proxy/outbound"
)

type direction uint8

const (
	inboundRX direction = iota
	inboundTX
	outboundRX
	outboundTX
	directionCount
)

type counters [directionCount]atomic.Int64

// Traffic 以 xtun 为参照记录会话数据在两侧的收发字节数。
type Traffic struct {
	InboundRX  int64 `json:"inbound_rx"`
	InboundTX  int64 `json:"inbound_tx"`
	OutboundRX int64 `json:"outbound_rx"`
	OutboundTX int64 `json:"outbound_tx"`
}

// TrafficSummary 同时提供四向计数和原有的上传、下载字段。
type TrafficSummary struct {
	Upload   int64   `json:"upload"`
	Download int64   `json:"download"`
	Traffic  Traffic `json:"traffic"`
}

func (t Traffic) summary() TrafficSummary {
	return TrafficSummary{Upload: t.OutboundTX, Download: t.OutboundRX, Traffic: t}
}

func (c *counters) load() Traffic {
	return Traffic{
		InboundRX: c[inboundRX].Load(), InboundTX: c[inboundTX].Load(),
		OutboundRX: c[outboundRX].Load(), OutboundTX: c[outboundTX].Load(),
	}
}

type proxyPath uint8

const (
	mixed proxyPath = iota
	mixedProxy
	tun
	pathCount
)

// String 返回入口到出站的显示名称。
func (p proxyPath) String() string {
	return [...]string{"mixed", "mixed-proxy", "tun"}[p]
}

type pathKey struct {
	entry    proxyPath
	outbound outbound.Info
}

func (p pathKey) id() string {
	id := p.entry.String()
	if p.outbound.Pool != "" {
		id += "/@" + p.outbound.Pool
	}
	if p.outbound.Pool != "" || p.outbound.Type != outbound.DirectType || p.outbound.Name != outbound.DirectName {
		id += "/" + p.outbound.Name + "/" + p.outbound.Type + "/" + p.outbound.Address
	}
	// 热更新后，同一出站的旧会话和新会话可能绑定不同的网卡。
	if p.outbound.Interface != "" {
		id += "/" + p.outbound.Interface
	}
	return id
}

// PathSnapshot 记录一条代理路径的活跃会话数和进程启动后的累计流量。
type PathSnapshot struct {
	ID       string        `json:"id"`
	Entry    string        `json:"entry"`
	Outbound outbound.Info `json:"outbound"`
	Active   int           `json:"active"`
	Traffic  Traffic       `json:"traffic"`
}

// Paths 返回所记录的代理路径、活跃会话数和累计流量。
func (m *Manager) Paths() []PathSnapshot {
	m.mu.Lock()
	paths := make([]PathSnapshot, 0, len(m.paths))
	active := make(map[*counters]int)
	for _, s := range m.active {
		active[s.path]++
	}
	for key, counts := range m.paths {
		traffic := counts.load()
		if key.outbound.Type == outbound.PoolType && active[counts] == 0 && traffic == (Traffic{}) {
			continue
		}
		paths = append(paths, PathSnapshot{
			ID: key.id(), Entry: key.entry.String(), Outbound: key.outbound, Active: active[counts], Traffic: traffic,
		})
	}
	m.mu.Unlock()
	sort.Slice(paths, func(i, j int) bool { return paths[i].ID < paths[j].ID })
	return paths
}

// Totals 返回进程启动以来的累计流量，包含已退出历史缓存的会话。
func (m *Manager) Totals() TrafficSummary {
	var total Traffic
	m.mu.Lock()
	for _, counts := range m.paths {
		t := counts.load()
		total.InboundRX += t.InboundRX
		total.InboundTX += t.InboundTX
		total.OutboundRX += t.OutboundRX
		total.OutboundTX += t.OutboundTX
	}
	m.mu.Unlock()
	return total.summary()
}

// Stats 返回本会话当前的累计流量。
func (s *Session) Stats() Traffic {
	return s.traffic.load()
}

func (s *Session) add(dir direction, n int64) {
	if n > 0 {
		s.traffic[dir].Add(n)
		s.path[dir].Add(n)
	}
}

// Receive 记录协议处理器已消费的入站字节数。
func (s *Session) Receive(n int64) {
	s.add(inboundRX, n)
}

// Send 记录批量转发时出站套接字实际接受的字节。
func (s *Session) Send(n int64) {
	s.add(outboundTX, n)
}

// Reply 记录没有经过流式连接包装器的回包。
func (s *Session) Reply(received, sent int64) {
	s.add(outboundRX, received)
	s.add(inboundTX, sent)
}

// CountInboundReader 统计从可能包含预读数据的入站读取器消费的字节。
func (s *Session) CountInboundReader(r io.Reader) io.Reader {
	return &countedReader{Reader: r, session: s}
}

// CountInbound 统计入站连接的读取和写入。
func (s *Session) CountInbound(c net.Conn) net.Conn {
	return &countedConn{Conn: c, session: s, rx: inboundRX, tx: inboundTX}
}

// CountOutbound 统计目标连接的读取和写入。
func (s *Session) CountOutbound(c net.Conn) net.Conn {
	return &countedConn{Conn: c, session: s, rx: outboundRX, tx: outboundTX}
}

type countedReader struct {
	io.Reader
	session *Session
}

// Read 读取并累计消费的入站字节。
func (r *countedReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	r.session.Receive(int64(n))
	return n, err
}

type countedConn struct {
	net.Conn
	session *Session
	rx, tx  direction
}

// Read 读取并累计接收的字节。
func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.session.add(c.rx, int64(n))
	return n, err
}

// ReadPacket 累计报文字节，并在底层提供地址时保留报文来源。
func (c *countedConn) ReadPacket(b []byte) (int, net.Addr, error) {
	if reader, ok := c.Conn.(outbound.PacketReader); ok {
		n, source, err := reader.ReadPacket(b)
		c.session.add(c.rx, int64(n))
		return n, source, err
	}
	n, err := c.Read(b)
	return n, nil, err
}

// Write 写入并累计发送的字节。
func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.session.add(c.tx, int64(n))
	return n, err
}

// CloseWrite 在底层连接支持半关闭时关闭写端，否则关闭连接。
func (c *countedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}
