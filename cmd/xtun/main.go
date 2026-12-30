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

	"github.com/xmapst/xtun/internal/gateway"
)

func parseFlags() (gateway.Config, string) {
	var config gateway.Config
	var logFile string
	flag.StringVar(&config.Listen, "listen", ":7890", "混合代理监听地址")
	flag.StringVar(&logFile, "log-file", "", "日志文件路径，留空时输出到终端")
	flag.StringVar(&config.Storage, "storage", "/var/lib/xtun", "持久化数据目录")
	flag.StringVar(&config.WebUI, "webui", "127.0.0.1:9090", "WebUI 监听地址，留空禁用")
	flag.Parse()
	return config, logFile
}

func main() {
	config, logFile := parseFlags()
	if logFile != "" {
		if err := xslog.Setup(xslog.WithFile(logFile)); err != nil {
			slog.Error("log setup failed", slog.String("path", logFile), slog.String("error", err.Error()))
			os.Exit(1)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := gateway.Run(ctx, config)
	cancel()
	if err != nil {
		slog.Error("gateway failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
