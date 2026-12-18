// Command xtun 启动 Linux 透明网关、混合代理和可选的管理控制台。
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/xmapst/xslog"
)

func (g *gateway) parseFlags() {
	flag.StringVar(&g.listen, "listen", ":7890", "混合代理监听地址")
	flag.StringVar(&g.webui, "webui", "127.0.0.1:9090", "WebUI 监听地址，留空禁用")
	flag.Func("trusted-proxy", "允许发送 PROXY 头的 IP 或 CIDR，可重复指定，默认仅回环地址", func(value string) error {
		g.trustedProxies = append(g.trustedProxies, value)
		return nil
	})
	flag.Parse()
}

func main() {
	xslog.SetLevel(slog.LevelDebug)
	var g gateway
	g.parseFlags()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := g.run(ctx)
	cancel()
	if err != nil {
		slog.Error("gateway failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
