package monitor

import (
	"io"
	"net"
	"sync/atomic"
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

func (p proxyPath) String() string {
	return [...]string{"mixed", "mixed-proxy", "tun"}[p]
}

// PathSnapshot 记录一条代理路径的活跃会话数和进程启动后的累计流量。
type PathSnapshot struct {
	ID      string  `json:"id"`
	Active  int     `json:"active"`
	Traffic Traffic `json:"traffic"`
}

// Paths 返回可用的代理路径，包含当前没有活跃会话的路径。
func (m *Manager) Paths() []PathSnapshot {
	paths := make([]PathSnapshot, pathCount)
	m.mu.Lock()
	for _, s := range m.active {
		paths[s.path].Active++
	}
	m.mu.Unlock()
	for i := range paths {
		paths[i].ID = proxyPath(i).String()
		paths[i].Traffic = m.totals[i].load()
	}
	return paths
}

// Totals 返回进程启动以来的累计流量，包含已退出历史缓存的会话。
func (m *Manager) Totals() TrafficSummary {
	var total Traffic
	for i := range m.totals {
		t := m.totals[i].load()
		total.InboundRX += t.InboundRX
		total.InboundTX += t.InboundTX
		total.OutboundRX += t.OutboundRX
		total.OutboundTX += t.OutboundTX
	}
	return total.summary()
}

// Stats 返回本会话当前的累计流量。
func (s *Session) Stats() Traffic {
	return s.traffic.load()
}

func (s *Session) add(dir direction, n int64) {
	if n > 0 {
		s.traffic[dir].Add(n)
		s.manager.totals[s.path][dir].Add(n)
	}
}

// Receive 记录协议处理器已消费的入站字节数。
func (s *Session) Receive(n int64) {
	s.add(inboundRX, n)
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

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.session.add(c.rx, int64(n))
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.session.add(c.tx, int64(n))
	return n, err
}

// CloseWrite 将 TCP 半关闭传递给底层连接。
func (c *countedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}
