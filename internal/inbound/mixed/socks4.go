package mixed

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
)

func (h *handshake) socks4() error {
	var req [8]byte
	if _, err := io.ReadFull(h.reader, req[:]); err != nil {
		return err
	}
	h.session.Reply = func(err error) error {
		reply := [8]byte{0, 0x5a}
		if err != nil {
			reply[1] = 0x5b
		}
		_, writeErr := h.client.Write(reply[:])
		return writeErr
	}
	port := binary.BigEndian.Uint16(req[2:])
	if req[1] != 1 || port == 0 {
		err := fmt.Errorf("无效的 SOCKS4 请求")
		_ = h.session.Reply(err)
		return err
	}
	if err := h.ignoreSOCKS4UserID(); err != nil {
		return err
	}
	h.session.Protocol = "socks4"
	host := net.IP(req[4:]).String()
	if req[4] == 0 && req[5] == 0 && req[6] == 0 && req[7] != 0 {
		name, err := h.reader.ReadSlice(0)
		if err != nil {
			return err
		}
		if len(name) < 2 || len(name) > 256 {
			return fmt.Errorf("无效的 SOCKS4a 域名")
		}
		h.session.Protocol = "socks4a"
		host = string(name[:len(name)-1])
	}
	h.session.Destination = net.JoinHostPort(host, strconv.Itoa(int(port)))
	return nil
}

// ignoreSOCKS4UserID 丢弃以 NUL 结尾的 USERID，保留紧随其后的域名或应用数据。
func (h *handshake) ignoreSOCKS4UserID() error {
	for {
		_, err := h.reader.ReadSlice(0)
		if err != bufio.ErrBufferFull {
			return err
		}
	}
}
