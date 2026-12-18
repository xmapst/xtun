package mixed

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
)

func (h *handshake) socks5() error {
	var hello [2]byte
	if _, err := io.ReadFull(h.reader, hello[:]); err != nil {
		return err
	}
	methods := make([]byte, int(hello[1]))
	if _, err := io.ReadFull(h.reader, methods); err != nil {
		return err
	}
	switch {
	case bytes.IndexByte(methods, 0) >= 0:
		if _, err := h.client.Write([]byte{5, 0}); err != nil {
			return err
		}
	case bytes.IndexByte(methods, 2) >= 0:
		if err := h.ignoreCredentials(); err != nil {
			return err
		}
	default:
		_, _ = h.client.Write([]byte{5, 0xff})
		return fmt.Errorf("不支持的 SOCKS5 认证方式")
	}
	var req [4]byte
	if _, err := io.ReadFull(h.reader, req[:]); err != nil {
		return err
	}
	if req[0] != 5 || req[2] != 0 {
		return h.fail(1)
	}
	if req[1] != 1 {
		return h.fail(7)
	}
	var size int
	switch req[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		n, err := h.reader.ReadByte()
		if err != nil {
			return err
		}
		if n == 0 {
			return h.fail(8)
		}
		size = int(n)
	default:
		return h.fail(8)
	}
	addr := make([]byte, size+2)
	if _, err := io.ReadFull(h.reader, addr); err != nil {
		return err
	}
	host := string(addr[:size])
	if req[3] != 3 {
		host = net.IP(addr[:size]).String()
	}
	port := binary.BigEndian.Uint16(addr[size:])
	if port == 0 {
		return h.fail(1)
	}
	h.session.Protocol = "socks5"
	h.session.Destination = net.JoinHostPort(host, strconv.Itoa(int(port)))
	h.session.Reply = func(err error) error {
		if err != nil {
			return h.reply5(5)
		}
		return h.reply5(0)
	}
	return nil
}

func (h *handshake) fail(code byte) error {
	if err := h.reply5(code); err != nil {
		return err
	}
	return fmt.Errorf("SOCKS5 请求失败，状态码 %d", code)
}

func (h *handshake) reply5(code byte) error {
	_, err := h.client.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

// ignoreCredentials 读取并丢弃 RFC 1929 凭据，只检查子协商帧格式。
func (h *handshake) ignoreCredentials() error {
	if _, err := h.client.Write([]byte{5, 2}); err != nil {
		return err
	}
	version, err := h.reader.ReadByte()
	if err != nil {
		return err
	}
	if version != 1 {
		_, _ = h.client.Write([]byte{1, 1})
		return fmt.Errorf("无效的 SOCKS5 子协商版本")
	}
	for range 2 {
		size, err := h.reader.ReadByte()
		if err != nil {
			return err
		}
		if _, err = h.reader.Discard(int(size)); err != nil {
			return err
		}
	}
	_, err = h.client.Write([]byte{1, 0})
	return err
}
