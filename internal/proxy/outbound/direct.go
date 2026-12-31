package outbound

import (
	"context"

	"github.com/xmapst/xtun/internal/network/dialer"
)

// DirectName 是路由规则中的内置直连出站名称。
const DirectName = "DIRECT"

// DirectType 是直连出站的类型。
const DirectType = "direct"

type direct struct {
	dialer dialer.Connector
}

// Info 返回直连出站的类型和绑定网卡。
func (d direct) Info() Info {
	return Info{Type: DirectType, Interface: dialer.BoundInterface(d.dialer)}
}

// DialContext 使用直连拨号器连接目标地址。
func (d direct) DialContext(ctx context.Context, network, address string) (Connection, error) {
	conn, err := d.dialer.DialContext(ctx, network, address)
	if err != nil {
		return Connection{}, err
	}
	return Connection{Conn: conn, Target: conn.RemoteAddr()}, nil
}

// NewDirect 创建使用指定底层拨号器的直连出站。
func NewDirect(connector dialer.Connector) Outbound {
	return direct{dialer: connector}
}
