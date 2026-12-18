// Package tun 通过 Linux TUN 设备收发 IP 包，并由 gVisor 建立 TCP 和 UDP 会话。
package tun

import (
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// DeviceConfig 指定 TUN 设备名和与用户态协议栈共用的 MTU。
type DeviceConfig struct {
	Name string
	MTU  uint32
}

// Open 打开不带包信息头的 TUN 设备，调用方负责关闭返回的文件。
func (c DeviceConfig) Open() (*os.File, error) {
	ifr, err := unix.NewIfreq(c.Name)
	if err != nil {
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	// 先绑定设备再交给 Go 的网络轮询器，保证 Close 能唤醒阻塞的读写。
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

// Configure 设置 MTU，按需添加 IPv4 地址并启用接口。
func (c DeviceConfig) Configure() (netlink.Link, error) {
	l, err := netlink.LinkByName(c.Name)
	if err != nil {
		return nil, err
	}
	if err := netlink.LinkSetMTU(l, int(c.MTU)); err != nil {
		return nil, err
	}
	// 本机连接的 SYN-ACK 从 TUN 进入内核。为接口启用 IPv4，不导入整段路由。
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	var addr netlink.Addr
	if len(addrs) != 0 {
		addr = addrs[0]
	} else {
		addr.IPNet = &net.IPNet{IP: net.IPv4(198, 18, 0, 1), Mask: net.CIDRMask(32, 32)}
		addr.Flags = unix.IFA_F_NOPREFIXROUTE
		if err := netlink.AddrAdd(l, &addr); err != nil {
			return nil, fmt.Errorf("配置 TUN 地址 %s 失败 %w", addr.IPNet, err)
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return nil, err
	}
	slog.Info("tun configured", slog.String("interface", c.Name), slog.Int("tun_index", l.Attrs().Index),
		slog.String("ipv4_address", addr.IPNet.String()), slog.Int("mtu", int(c.MTU)))
	return l, nil
}

// ReadLoop 只观察报头，不能与 Run 同时读取设备。
// stop 在两次读取之间生效，调用 Close 可以中断阻塞中的读取。
func (t *Inbound) ReadLoop(stop <-chan struct{}, observe func(net.IP, net.IP, uint8)) {
	buf := make([]byte, maxPacketSize)
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, err := t.device.Read(buf)
		if err != nil {
			return
		}
		if pkt, ok := Packet(buf[:n]).header(); ok && observe != nil {
			observe(pkt.src.AsSlice(), pkt.dst.AsSlice(), pkt.proto)
		}
	}
}
