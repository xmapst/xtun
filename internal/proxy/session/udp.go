package session

import (
	"encoding/binary"
	"errors"
	"io"
	"net"

	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/telemetry/monitor"
)

// directUDPUpload 仅在入站支持合并读取且出站为已连接的 UDP 套接字时启用分段。
func (h *Handler) directUDPUpload(src, dst net.Conn, tracked *monitor.Session) packetTransfer {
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
		if oob == nil {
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
