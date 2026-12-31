// Package dialer 统一建立 TCP 连接、UDP 套接字和监听器。
package dialer

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/database64128/tfo-go"
	"golang.org/x/sys/unix"
)

// DefaultTimeout 是解析和建立出站连接的默认总时限。
const DefaultTimeout = 10 * time.Second

// Connector 建立一个底层连接。
type Connector interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// CheckDestination 在连接建立前检查实际的套接字对端。
type CheckDestination func(network, address string) error

// Config 配置连接和监听。地址族可用 tcp4、tcp6、udp4 或 udp6 指定。
type Config struct {
	LocalAddr        net.Addr
	Resolver         *net.Resolver
	CheckDestination CheckDestination
	// Interface 指定绑定的设备，留空时由系统路由选择。
	Interface string
	// Timeout 为零时使用 DefaultTimeout。
	Timeout time.Duration
	// FallbackDelay 配置 TCP 的 IPv4/IPv6 回退，为零时使用 Go 的默认值。
	FallbackDelay time.Duration
	RoutingMark   uint32
	// TCPFastOpen 为 TCP 监听和拨号尝试启用 Fast Open。
	// 拨号后必须先写入数据，等待服务端先发数据的协议应保持关闭。
	TCPFastOpen bool
	// ReusePort 允许监听器使用 SO_REUSEPORT 共享本地地址。
	ReusePort bool
	// sessionResolver 只允许业务出站使用会话解析器，防止上游引导解析递归。
	sessionResolver bool
}

// Dialer 配置建立后可由多个会话并发使用。零值使用 Go 的默认套接字设置。
type Dialer struct {
	config Config
	dial   net.Dialer
	listen net.ListenConfig
}

// New 创建使用指定解析器和套接字策略的连接建立器。
func New(config Config) *Dialer {
	if config.Timeout == 0 {
		config.Timeout = DefaultTimeout
	}
	return config.dialer()
}

func (c Config) dialer() *Dialer {
	control := c.socketControl(false)
	resolver := c.Resolver
	// 自动生成的系统解析器随网卡和标记重建。显式指定的解析器独立选路。
	if resolver == nil && (c.RoutingMark != 0 || c.Interface != "") {
		dns := net.Dialer{Timeout: c.Timeout, Control: control}
		resolver = &net.Resolver{PreferGo: true, Dial: dns.DialContext}
	}
	return &Dialer{
		config: c,
		dial: net.Dialer{
			Timeout:       c.Timeout,
			Resolver:      resolver,
			LocalAddr:     c.LocalAddr,
			FallbackDelay: c.FallbackDelay,
			Control:       control,
		},
		listen: net.ListenConfig{
			Control: c.socketControl(true),
		},
	}
}

// Resolver 返回拨号器使用的域名解析器。
func (d *Dialer) Resolver() *net.Resolver {
	if d.dial.Resolver != nil {
		return d.dial.Resolver
	}
	return net.DefaultResolver
}

// WithResolver 返回保留套接字策略、使用指定解析器连接的副本。
func (d *Dialer) WithResolver(resolver *net.Resolver) *Dialer {
	return d.WithOutboundResolver(resolver, false)
}

// WithOutboundResolver 为业务出站启用可按会话选择的解析器。
func (d *Dialer) WithOutboundResolver(resolver *net.Resolver, bySource bool) *Dialer {
	config := d.config
	config.Resolver = resolver
	config.sessionResolver = bySource
	return config.dialer()
}

type resolverKey struct{}

// WithSessionResolver 仅为当前出站拨号指定解析器，保留共享拨号器的网卡和防环路设置。
func WithSessionResolver(ctx context.Context, resolver *net.Resolver) context.Context {
	return context.WithValue(ctx, resolverKey{}, resolver)
}

// WithInterface 切换套接字的绑定设备，保留显式指定的解析器。
func (d *Dialer) WithInterface(name string) *Dialer {
	config := d.config
	config.Interface = name
	return config.dialer()
}

// BoundInterface 返回拨号器配置的网卡名，空值表示未指定。
func BoundInterface(connector Connector) string {
	if d, ok := connector.(*Dialer); ok {
		return d.config.Interface
	}
	return ""
}

// ValidInterfaceName 检查 Linux 出口设备名，排除网关自身的 TUN。
// 设备可能在配置加载后才上线，因此这里不检查链路状态。
func ValidInterfaceName(name string) bool {
	return name != "" && len(name) < unix.IFNAMSIZ && utf8.ValidString(name) &&
		name != "." && name != ".." && name != "xtun" && !strings.ContainsAny(name, "/:") &&
		!strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// WithTCPFastOpen 返回仅切换 TCP Fast Open 策略的副本，保留已配置的解析器。
func (d *Dialer) WithTCPFastOpen(enabled bool) *Dialer {
	config := d.config
	config.TCPFastOpen = enabled
	return config.dialer()
}

// DialContext 解析地址并建立连接，按 network 选择协议和地址族。
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.config.sessionResolver {
		if resolver, ok := ctx.Value(resolverKey{}).(*net.Resolver); ok {
			dial := d.dial
			dial.Resolver = resolver
			return dial.DialContext(ctx, network, address)
		}
	}
	return d.dial.DialContext(ctx, network, address)
}

// Listen 创建流式监听器。
func (d *Dialer) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return d.listen.Listen(ctx, network, address)
}

// ListenPacket 创建非连接型报文套接字。
func (d *Dialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return d.listen.ListenPacket(ctx, network, address)
}

func (c Config) socketControl(listen bool) func(string, string, syscall.RawConn) error {
	check := c.CheckDestination
	if listen {
		check = nil
	}
	reusePort := listen && c.ReusePort
	needOptions := c.Interface != "" || c.RoutingMark != 0 || reusePort
	if !needOptions && check == nil && !c.TCPFastOpen {
		return nil
	}
	return func(network, address string, conn syscall.RawConn) error {
		if check != nil {
			if err := check(network, address); err != nil {
				return err
			}
		}
		fastOpen := c.TCPFastOpen && (network == "tcp" || network == "tcp4" || network == "tcp6")
		if !needOptions && !fastOpen {
			return nil
		}
		var optionErr error
		if err := conn.Control(func(fd uintptr) {
			optionErr = c.setSocketOptions(int(fd), reusePort)
			if optionErr != nil || !fastOpen {
				return
			}
			// 只忽略可选的 TFO 设置失败，在同一套接字上继续普通 TCP。
			// 不重拨，也不修改并发会话共用的 Control。
			if listen {
				_ = tfo.SetTFOListener(fd)
			} else {
				_ = tfo.SetTFODialer(fd)
			}
		}); err != nil {
			return err
		}
		return optionErr
	}
}

func (c Config) setSocketOptions(fd int, reusePort bool) error {
	if c.Interface != "" {
		if err := unix.BindToDevice(fd, c.Interface); err != nil {
			return os.NewSyscallError("SO_BINDTODEVICE", err)
		}
	}
	if c.RoutingMark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(c.RoutingMark)); err != nil {
			return os.NewSyscallError("SO_MARK", err)
		}
	}
	if reusePort {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			return os.NewSyscallError("SO_REUSEPORT", err)
		}
	}
	return nil
}
