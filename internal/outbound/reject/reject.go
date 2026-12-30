// Package reject 提供内置的拒绝出站。
package reject

import (
	"context"
	"errors"

	"github.com/xmapst/xtun/internal/outbound"
)

// Name 是路由规则中的内置出站名称。
const Name = "REJECT"

// Type 是拒绝出站的类型。
const Type = "reject"

// ErrRejected 表示请求被路由规则拒绝。
var ErrRejected = errors.New("rejected")

type reject struct{}

func (reject) Info() outbound.Info { return outbound.Info{Type: Type} }

func (reject) DialContext(context.Context, string, string) (outbound.Connection, error) {
	return outbound.Connection{}, ErrRejected
}

// New 返回无需拨号器的拒绝出站。
func New() outbound.Outbound { return reject{} }
