package mixed

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/xmapst/xtun/internal/proxy/outbound"
	"io"
	"net/netip"

	socks "github.com/xmapst/xtun/internal/proxy/internal/socks5"
)

const (
	socks5Connect   = 1
	socks5Associate = 3
)

func (h *handshake) socks5() error {
	if err := h.negotiateSOCKS5(); err != nil {
		return err
	}
	var req [4]byte
	if _, err := io.ReadFull(h.reader, req[:]); err != nil {
		return err
	}
	if req[0] != 5 || req[2] != 0 {
		return h.fail(1)
	}
	if req[1] != socks5Connect && req[1] != socks5Associate {
		return h.fail(7)
	}
	var domainLen byte
	if req[3] == 3 {
		b, err := h.reader.Peek(1)
		if err != nil {
			return err
		}
		domainLen = b[0]
	}
	size := socks.AddressSize(req[3], domainLen)
	if size == 0 {
		return h.fail(8)
	}
	addr, err := h.reader.Peek(size + 2)
	if err != nil {
		return err
	}
	endpoint := socks.DecodeAddress(req[3], addr)
	_, _ = h.reader.Discard(size + 2)
	h.session.Protocol = "socks5"
	if req[1] == socks5Associate {
		if !h.session.Source.IsValid() {
			return h.fail(1)
		}
		// 客户端可能在 NAT 后面，来源 IP 以控制连接为准。
		h.udpClient = netip.AddrPortFrom(h.session.Source.Addr(), endpoint.Port)
		return nil
	}
	if endpoint.Port == 0 {
		return h.fail(1)
	}
	h.session.Destination = endpoint.String()
	h.session.Reply = func(err error) error {
		if errors.Is(err, outbound.ErrRejected) {
			return h.reply5(2)
		}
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

// negotiateSOCKS5 优先免认证，客户端只提供用户名密码时接受任意凭据。
func (h *handshake) negotiateSOCKS5() error {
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
		_, err := h.client.Write([]byte{5, 0})
		return err
	case bytes.IndexByte(methods, 2) >= 0:
		return h.ignoreSOCKS5Credentials()
	default:
		_, _ = h.client.Write([]byte{5, 0xff})
		return fmt.Errorf("不支持的 SOCKS5 认证方式")
	}
}

// ignoreSOCKS5Credentials 读完 RFC 1929 用户名和密码后立即返回认证成功。
func (h *handshake) ignoreSOCKS5Credentials() error {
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
