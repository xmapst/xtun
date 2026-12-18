// Command xtun 启动 Linux 透明网关、混合代理和可选的管理控制台。
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/xmapst/xslog"
)

func (g *gateway) parseFlags() {
	flag.StringVar(&g.listen, "listen", ":7890", "混合代理监听地址")
	flag.StringVar(&g.logFile, "log-file", "", "日志文件路径，留空时输出到终端")
	flag.Func("bypass-mark", "直连出站使用的 SO_MARK，默认 256", func(value string) error {
		n, err := strconv.ParseUint(value, 0, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("无效的 bypass mark %q，应为 1 到 4294967295", value)
		}
		g.bypassMark = uint32(n)
		return nil
	})
	flag.StringVar(&g.webui, "webui", "127.0.0.1:9090", "WebUI 监听地址，留空禁用")
	flag.Func("trusted-proxy", "允许发送 PROXY 头的 IP 或 CIDR，可重复指定，默认仅回环地址", func(value string) error {
		g.trustedProxies = append(g.trustedProxies, value)
		return nil
	})
	flag.Parse()
}

func main() {
	var g = &gateway{
		trustedProxies: []string{
			"::1/128",
			"10.0.0.0/8",
			"127.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
		},
	}
	g.bypassMark = 0x100
	g.parseFlags()
	if g.logFile != "" {
		if err := xslog.Setup(xslog.WithFile(g.logFile)); err != nil {
			slog.Error("log setup failed", slog.String("path", g.logFile), slog.String("error", err.Error()))
			os.Exit(1)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := g.run(ctx)
	cancel()
	if err != nil {
		slog.Error("gateway failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
