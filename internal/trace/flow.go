// Package trace 关联 TC、TUN 和用户态会话中的同一条双向流。
package trace

import (
	"hash/maphash"
	"log/slog"
	"net/netip"
)

var seed = maphash.MakeSeed()

// Flow 使用 IP 协议号和两端的地址、端口描述一条网络流。
type Flow struct {
	Protocol            uint8
	Source, Destination netip.AddrPort
}

// Attr 使用进程内稳定的五元组指纹，不需要保存每条连接的映射。
func (f Flow) Attr() slog.Attr {
	if !f.Source.IsValid() || !f.Destination.IsValid() {
		return slog.Attr{}
	}
	if f.Source.Compare(f.Destination) > 0 {
		f.Source, f.Destination = f.Destination, f.Source
	}
	return slog.Uint64("flow_id", maphash.Comparable(seed, f))
}
