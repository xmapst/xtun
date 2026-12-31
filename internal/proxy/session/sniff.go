package session

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/wzshiming/sni/httpsni"
	"github.com/wzshiming/sni/quicsni"
	"github.com/wzshiming/sni/tlssni"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const sniffLimit = 64 << 10

// 所有分片共用一个截止时间，避免每次收到少量数据后延长等待。
func startInspection(ctx context.Context, conn net.Conn, timeoutMS int) bool {
	if ctx.Err() != nil || timeoutMS <= 0 {
		return false
	}
	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	return conn.SetReadDeadline(deadline) == nil
}

// sniffTCP 只检查明文握手和请求头。预读器可能多读正文，失败或超时时也要原样重放。
func sniffTCP(ctx context.Context, conn net.Conn, timeoutMS int) (string, string, io.Reader) {
	if !startInspection(ctx, conn, timeoutMS) {
		return "", "", nil
	}
	defer conn.SetReadDeadline(time.Time{})

	var prefix bytes.Buffer
	reader := bufio.NewReader(io.TeeReader(io.LimitReader(conn, sniffLimit), &prefix))
	domain, protocol := streamDomain(reader)
	if prefix.Len() == 0 {
		return "", "", nil
	}
	return domain, protocol, io.MultiReader(&prefix, conn)
}

func streamDomain(reader *bufio.Reader) (string, string) {
	first, err := reader.Peek(1)
	if err != nil {
		return "", ""
	}
	switch {
	case first[0] == 0x16:
		if host, err := tlssni.Host(reader); err == nil {
			return host, "tls"
		}
	case first[0] >= 'A' && first[0] <= 'Z':
		if first[0] == 'P' {
			if b, _ := reader.Peek(4); string(b) == "PRI " {
				return http2Host(reader), "h2c"
			}
		}
		if first[0] == 'C' {
			if b, _ := reader.Peek(8); string(b) == "CONNECT " {
				if req, err := http.ReadRequest(reader); err == nil {
					return authorityHost(req.Host), "http"
				}
				return "", ""
			}
		}
		if host, err := httpsni.Host(reader); err == nil {
			return authorityHost(host), "http"
		}
	}
	return "", ""
}

func authorityHost(authority string) string {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return authority
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return ""
	}
	return host
}

// http2Host 只处理明文 HTTP/2 的首个请求，交给标准帧读取器拼接 CONTINUATION。
func http2Host(r *bufio.Reader) string {
	preface, err := r.Peek(len(http2.ClientPreface))
	if err != nil || string(preface) != http2.ClientPreface {
		return ""
	}
	_, _ = r.Discard(len(preface))
	frames := http2.NewFramer(nil, r)
	frames.SetMaxReadFrameSize(16384)
	frames.MaxHeaderListSize = sniffLimit
	frames.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	for range 32 {
		frame, err := frames.ReadFrame()
		if err != nil {
			return ""
		}
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			if f.Truncated || f.PseudoValue("method") == "" {
				return ""
			}
			if host := f.PseudoValue("authority"); host != "" {
				return authorityHost(host)
			}
			for _, field := range f.RegularFields() {
				if field.Name == "host" {
					return authorityHost(field.Value)
				}
			}
			return ""
		case *http2.SettingsFrame, *http2.WindowUpdateFrame, *http2.PriorityFrame, *http2.PingFrame:
		default:
			return ""
		}
	}
	return ""
}

// 入口只检查公开首部，不持有协议栈的首包。v1 和 v2 的 Initial 类型位不同。
func quicInitial(first []byte) bool {
	if len(first) < 1200 || first[0]&0xc0 != 0xc0 {
		return false
	}
	switch binary.BigEndian.Uint32(first[1:5]) {
	case 1:
		return first[0]&0x30 == 0
	case 0x6b3343cf:
		return first[0]&0x30 == 0x10
	}
	return false
}

// 限制累计预读量，不能用 LimitReader 截断最后一份 UDP 报文。
type datagramReader struct {
	conn      net.Conn
	remaining int
}

func (r *datagramReader) Read(buf []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n, err := r.conn.Read(buf)
	r.remaining -= n
	return n, err
}

func sniffQUIC(ctx context.Context, conn net.Conn, timeoutMS int) (string, [][]byte) {
	if !startInspection(ctx, conn, timeoutMS) {
		return "", nil
	}
	defer conn.SetReadDeadline(time.Time{})
	host, packets, err := quicsni.PeekHost(&datagramReader{conn: conn, remaining: sniffLimit})
	if err != nil {
		return "", packets
	}
	return host, packets
}
