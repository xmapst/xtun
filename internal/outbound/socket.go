package outbound

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// DialTimeout 是建立出站连接的默认超时。
const DialTimeout = 10 * time.Second

// NewMarkedDialer 为底层连接和 DNS 套接字设置防环路标记。
func NewMarkedDialer(mark uint32, check CheckDestination) *net.Dialer {
	control := func(network, address string, rc syscall.RawConn) error {
		if check != nil {
			if err := check(network, address); err != nil {
				return err
			}
		}
		var setErr error
		if err := rc.Control(func(fd uintptr) {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return setErr
	}
	return &net.Dialer{Timeout: DialTimeout, Control: control}
}
