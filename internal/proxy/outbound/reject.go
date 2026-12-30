package outbound

import (
	"context"
	"errors"
)

// RejectName 是路由规则中的内置拒绝出站名称。
const RejectName = "REJECT"

// RejectType 是拒绝出站的类型。
const RejectType = "reject"

// ErrRejected 表示请求被路由规则拒绝。
var ErrRejected = errors.New("rejected")

type reject struct{}

// Info 返回拒绝出站的类型。
func (reject) Info() Info { return Info{Type: RejectType} }

// DialContext 立即返回拒绝结果。
func (reject) DialContext(context.Context, string, string) (Connection, error) {
	return Connection{}, ErrRejected
}

// NewReject 返回无需拨号器的拒绝出站。
func NewReject() Outbound { return reject{} }
