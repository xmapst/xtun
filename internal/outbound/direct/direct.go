// Package direct 建立到目标的直连套接字。
package direct

import (
	"context"

	"github.com/xmapst/xtun/internal/outbound"
)

// Name 是路由规则中的内置直连出站名称。
const Name = "DIRECT"

// Type 是直连出站的类型。
const Type = "direct"

type direct struct {
	dialer outbound.Dialer
}

func (direct) Info() outbound.Info { return outbound.Info{Type: Type} }

func (d direct) DialContext(ctx context.Context, network, address string) (outbound.Connection, error) {
	conn, err := d.dialer.DialContext(ctx, network, address)
	if err != nil {
		return outbound.Connection{}, err
	}
	return outbound.Connection{Conn: conn, Target: conn.RemoteAddr()}, nil
}

// New 创建使用指定底层拨号器的直连出站。
func New(dialer outbound.Dialer) outbound.Outbound {
	return direct{dialer: dialer}
}
