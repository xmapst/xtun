package icmp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/network/mipstack"
)

// UDP 使用已连接出站套接字的独立错误队列，内核负责校验并匹配出站四元组。
type UDP struct {
	raw  syscall.RawConn
	v6   bool
	hops int
	df   bool
}

func NewUDP(conn *net.UDPConn, v6 bool) (*UDP, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	u := &UDP{raw: raw, v6: v6}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		level, recv, ttl := unix.IPPROTO_IP, unix.IP_RECVERR, unix.IP_RECVTTL
		if v6 {
			level, recv, ttl = unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_RECVHOPLIMIT
		}
		optErr = unix.SetsockoptInt(int(fd), level, recv, 1)
		if optErr == nil {
			optErr = unix.SetsockoptInt(int(fd), level, ttl, 1)
		}
	})
	if err != nil || optErr != nil {
		return nil, errors.Join(err, optErr)
	}
	return u, nil
}

// SetPacketOptions 由上传协程独占，只在转发属性改变时进入内核。
func (u *UDP) SetPacketOptions(hops int, df bool) error {
	if u.hops == hops && u.df == df {
		return nil
	}
	var optErr error
	err := u.raw.Control(func(fd uintptr) {
		if u.hops == 0 || u.df != df {
			optErr = setFragmentation(int(fd), u.v6, df)
			if optErr != nil {
				return
			}
		}
		level, ttl := unix.IPPROTO_IP, unix.IP_TTL
		if u.v6 {
			level, ttl = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
		}
		optErr = unix.SetsockoptInt(int(fd), level, ttl, hops)
	})
	if err != nil || optErr != nil {
		return errors.Join(err, optErr)
	}
	u.hops, u.df = hops, df
	return nil
}

// ReadError 读取 Linux sock_extended_err 和紧随其后的 SO_EE_OFFENDER。
// 本地 MTU 错误没有远端报告者，由调用方从网关地址发出。
func (u *UDP) ReadError() (mipstack.ICMPError, int, []byte, error) {
	var e mipstack.ICMPError
	var oob [256]byte
	var n, size int
	var payload [1232]byte
	var recvErr error
	err := u.raw.Control(func(fd uintptr) {
		size, n, _, _, recvErr = unix.Recvmsg(int(fd), payload[:], oob[:], unix.MSG_DONTWAIT|unix.MSG_ERRQUEUE)
	})
	if err != nil || recvErr != nil {
		return e, 0, nil, errors.Join(err, recvErr)
	}
	messages, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil {
		return e, 0, nil, err
	}
	level, recv, ttl, origin := int32(unix.IPPROTO_IP), int32(unix.IP_RECVERR), int32(unix.IP_TTL), byte(unix.SO_EE_ORIGIN_ICMP)
	if u.v6 {
		level, recv, ttl, origin = unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_HOPLIMIT, unix.SO_EE_ORIGIN_ICMP6
	}
	hops := 64
	for _, msg := range messages {
		d := msg.Data
		if msg.Header.Level != level {
			continue
		}
		if msg.Header.Type == ttl && len(d) >= 4 {
			hops = int(binary.NativeEndian.Uint32(d))
			continue
		}
		if msg.Header.Type != recv || len(d) < 16 {
			continue
		}
		errno := unix.Errno(binary.NativeEndian.Uint32(d))
		if errno == unix.EMSGSIZE {
			e.MTU = binary.NativeEndian.Uint32(d[8:12])
		}
		if d[4] == unix.SO_EE_ORIGIN_LOCAL {
			return e, 0, nil, errno
		}
		if d[4] != origin || len(d) < 24 {
			return e, 0, nil, unix.EINVAL
		}
		e.Type, e.Code = d[5], d[6]
		if (!u.v6 && e.Type == mipstack.ICMPv4TypeParameterProblem) || (u.v6 && e.Type == mipstack.ICMPv6TypeParameterProblem) {
			e.Pointer = binary.NativeEndian.Uint32(d[8:12])
		}
		family := binary.NativeEndian.Uint16(d[16:18])
		if !u.v6 && family == unix.AF_INET {
			e.Reporter = netip.AddrFrom4([4]byte(d[20:24]))
		}
		if u.v6 && family == unix.AF_INET6 && len(d) >= 40 {
			e.Reporter = netip.AddrFrom16([16]byte(d[24:40]))
		}
	}
	if !e.Reporter.IsValid() || e.Reporter.IsUnspecified() || hops < 1 || hops > 255 {
		return e, 0, nil, unix.EINVAL
	}
	return e, hops, payload[:size], nil
}
