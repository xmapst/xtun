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

func parseFlags() (gateway.Config, string, bool) {
	var config gateway.Config
	var logFile string
	flag.StringVar(&config.Listen, "listen", ":7890", "混合代理监听地址")
	flag.StringVar(&logFile, "log-file", "", "日志文件路径，留空时输出到终端")
	flag.StringVar(&config.Storage, "storage", "/var/lib/xtun", "持久化数据目录")
	flag.StringVar(&config.WebUI, "webui", "127.0.0.1:9090", "WebUI 监听地址，留空禁用")
	flag.StringVar(&config.WAN, "wan", "auto", "WAN 接口名，auto 按默认路由选择")
	flag.StringVar(&config.LAN, "lan", "auto", "额外 LAN 接口名，用逗号分隔，auto 自动探测，none 禁用额外 LAN 挂载")
	checkConfig := flag.Bool("check-config", false, "校验已保存的配置后退出")
	flag.Parse()
	return config, logFile, *checkConfig
}

func main() {
	config, logFile, checkConfig := parseFlags()
	if checkConfig {
		if err := gateway.ValidateConfig(config); err != nil {
			slog.Error("configuration invalid", slog.String("error", err.Error()))
			os.Exit(1)
		}
		slog.Info("configuration valid")
		return
	}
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
