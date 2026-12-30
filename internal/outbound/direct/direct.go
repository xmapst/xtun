// Package direct 建立到目标的直连套接字。
package direct

import (
	"context"

	"github.com/xmapst/xtun/internal/outbound"
)

type direct struct {
	dialer outbound.Dialer
}

func (direct) Info() outbound.Info { return outbound.Info{Type: "direct"} }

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
