package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/network/icmp"
	"github.com/xmapst/xtun/internal/network/mipstack"
	"github.com/xmapst/xtun/internal/telemetry/monitor"
)

// directUDPUpload 仅在入站支持合并读取且出站为已连接的 UDP 套接字时启用分段。
func (h *Handler) directUDPUpload(src, dst net.Conn, tracked *monitor.Session, path *udpPath) packetTransfer {
	in, ok := src.(interface {
		ReadCoalesced([]byte) (int, int, error)
	})
	out, direct := dst.(*net.UDPConn)
	if !ok || !direct || out.RemoteAddr() == nil {
		return nil
	}
	// 内核按需使用接收缓冲区，吸收下载突发。实际容量受 rmem_max 限制。
	_ = out.SetReadBuffer(4 << 20)
	oob := make([]byte, unix.CmsgSpace(2))
	header := unix.Cmsghdr{Level: unix.SOL_UDP, Type: unix.UDP_SEGMENT}
	header.SetLen(unix.CmsgLen(2))
	if _, err := binary.Encode(oob, binary.NativeEndian, header); err != nil {
		return nil
	}
	return func(buf []byte) (int, int, error) {
		var n, size int
		var err error
		if path != nil {
			var hops int
			var df bool
			n, size, hops, df, err = path.in.ReadForwarded(buf, oob != nil)
			if err == nil {
				err = path.setOptions(hops, df)
			}
		} else if oob == nil {
			n, err = src.Read(buf)
			size = n
		} else {
			n, size, err = in.ReadCoalesced(buf)
		}
		if err != nil {
			return 0, 0, err
		}
		if tracked != nil {
			tracked.Receive(int64(n))
		}
		count := 1
		var written int
		if n == size {
			written, err = out.Write(buf[:n])
		} else {
			count = n / size
			binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], uint16(size))
			written, _, err = out.WriteMsgUDP(buf[:n], oob, nil)
			if written == 0 && h.segmentationRejected(err) {
				// 内核或链路不支持本次分段时，按原始边界重发本批，后续逐包转发。
				oob = nil
				written, err = h.writeSegments(out, buf[:n], size)
			}
		}
		if tracked != nil {
			tracked.Send(int64(written))
		}
		if err == nil && written != n {
			err = io.ErrShortWrite
		}
		return written, count, err
	}
}

func (h *Handler) segmentationRejected(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE)
}

func (h *Handler) writeSegments(dst io.Writer, data []byte, size int) (int, error) {
	total := 0
	for len(data) > 0 {
		n, err := dst.Write(data[:size])
		total += n
		if err != nil {
			return total, err
		}
		if n != size {
			return total, io.ErrShortWrite
		}
		data = data[size:]
	}
	return total, nil
}

type udpPath struct {
	h                   *Handler
	in                  *mipstack.UDPConn
	out                 *icmp.UDP
	source, destination netip.Addr
	decrement           int
}

var errHopLimit = errors.New("hop limit exceeded")

// 直连 UDP 可能在创建出站套接字时就遇到本机无路由，此时还没有错误队列。
func (h *Handler) udpDialError(ctx context.Context, src net.Conn, cause error, device string) bool {
	in, ok := src.(*mipstack.UDPConn)
	if !ok || !(errors.Is(cause, unix.ENETUNREACH) || errors.Is(cause, unix.EHOSTUNREACH)) {
		return false
	}
	original := in.ForwardQuote(nil)
	if len(original) == 0 {
		original = in.InitialQuote()
	}
	if len(original) == 0 {
		return false
	}
	source := in.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	destination := in.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	mark := h.router.BypassMark()
	packet, err := icmp.LocalError(source, destination, original, cause, 0, device, mark)
	return err == nil && h.echo.client.SendLocal(ctx, mark, packet) == nil
}

func (h *Handler) udpPath(src, dst net.Conn) (*udpPath, error) {
	in, ok := src.(*mipstack.UDPConn)
	out, direct := dst.(*net.UDPConn)
	if !ok || !direct {
		return nil, nil
	}
	source := in.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	destination := in.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	u, err := icmp.NewUDP(out, source.Is6())
	if err != nil {
		return nil, err
	}
	return &udpPath{h, in, u, source, destination, 1 - h.hops(source, 1)}, nil
}

func (p *udpPath) setOptions(hops int, df bool) error {
	if hops <= p.decrement {
		return errHopLimit
	}
	return p.out.SetPacketOptions(hops-p.decrement, df)
}

func (p *udpPath) initialHops() error {
	quote := p.in.ForwardQuote(nil)
	if len(quote) < 20 {
		return unix.EINVAL
	}
	if p.source.Is6() {
		return p.setOptions(int(quote[7]), false)
	}
	return p.setOptions(int(quote[8]), quote[6]&0x40 != 0)
}

func (p *udpPath) reply(ctx context.Context, cause error, device string) bool {
	var mtu uint32
	if errors.Is(cause, errHopLimit) {
		cause = nil
	} else {
		failure, hops, data, err := p.out.ReadError()
		if err == nil {
			original := p.in.ForwardQuote(data)
			if len(original) == 0 {
				return false
			}
			packet, err := icmp.ErrorPacket(failure, p.source, original, hops)
			return err == nil && p.in.ReplyICMP(packet) == nil
		}
		mtu = failure.MTU
	}
	original := p.in.ForwardQuote(nil)
	if len(original) == 0 {
		return false
	}
	mark := p.h.router.BypassMark()
	packet, err := icmp.LocalError(p.source, p.destination, original, cause, mtu, device, mark)
	return err == nil && p.h.echo.client.SendLocal(ctx, mark, packet) == nil
}
