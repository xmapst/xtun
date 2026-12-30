// Package socks5 编解码 SOCKS5 地址和 UDP 数据报。
package socks5

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
)

// Address 可以表示 IP 地址或由代理解析的域名。
type Address struct {
	Host string
	Port uint16
}

// Network 返回 net.Addr 使用的地址类型。
func (a Address) Network() string { return "socks5" }

// String 返回带端口的主机地址。
func (a Address) String() string { return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))) }

// AppendTo 将地址类型、主机和端口追加到 b。
func (a Address) AppendTo(b []byte) ([]byte, error) {
	if ip, err := netip.ParseAddr(a.Host); err == nil {
		if ip.Zone() != "" {
			return nil, errors.New("SOCKS5 地址不支持 IPv6 区域")
		}
		return AppendAddrPort(b, netip.AddrPortFrom(ip, a.Port)), nil
	}
	if len(a.Host) == 0 || len(a.Host) > 255 {
		return nil, errors.New("SOCKS5 域名长度无效")
	}
	b = append(b, 3, byte(len(a.Host)))
	b = append(b, a.Host...)
	return binary.BigEndian.AppendUint16(b, a.Port), nil
}

// AddressSize 返回 ATYP 后的地址长度，域名包含长度字节。
func AddressSize(atyp, domainLen byte) int {
	switch atyp {
	case 1:
		return 4
	case 4:
		return 16
	case 3:
		if domainLen != 0 {
			return 1 + int(domainLen)
		}
	}
	return 0
}

// DecodeAddress 从长度已校验的地址字段解码主机和端口。
func DecodeAddress(atyp byte, raw []byte) Address {
	size := len(raw) - 2
	port := binary.BigEndian.Uint16(raw[size:])
	if atyp == 3 {
		return Address{Host: string(raw[1:size]), Port: port}
	}
	return Address{Host: net.IP(raw[:size]).String(), Port: port}
}

// AppendAddrPort 追加 IP 地址类型、地址字节和端口。
func AppendAddrPort(b []byte, endpoint netip.AddrPort) []byte {
	ip := endpoint.Addr().Unmap()
	if ip.Is4() {
		b = append(b, 1)
	} else {
		b = append(b, 4)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, endpoint.Port())
}

// ParsePacket 解封装一个完整 UDP 数据报。无效或分片报文返回零值地址。
func ParsePacket(packet []byte) (Address, []byte) {
	if len(packet) < 5 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return Address{}, nil
	}
	size := AddressSize(packet[3], packet[4])
	end := 4 + size + 2
	if size == 0 || len(packet) < end {
		return Address{}, nil
	}
	addr := DecodeAddress(packet[3], packet[4:end])
	if addr.Port == 0 {
		return Address{}, nil
	}
	return addr, packet[end:]
}
