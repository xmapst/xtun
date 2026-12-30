// Package gateway 组装并运行 xtun 的代理、管理端和网络控制器。
package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"golang.org/x/sync/errgroup"

	"github.com/xmapst/xtun/internal/control"
	"github.com/xmapst/xtun/internal/inbound/mixed"
	"github.com/xmapst/xtun/internal/inbound/tun"
	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/router"
	"github.com/xmapst/xtun/internal/session"
	"github.com/xmapst/xtun/internal/settings"
	"github.com/xmapst/xtun/internal/webui"
)

// Config 保存运行网关所需的监听地址和持久化目录。
type Config struct {
	Listen  string
	WebUI   string
	Storage string
}

// Run 启动网关并等待组件退出。
func Run(ctx context.Context, config Config) error {
	if config.Storage == "" {
		return errors.New("持久化数据目录不能为空")
	}
	if err := os.MkdirAll(config.Storage, 0700); err != nil {
		return fmt.Errorf("创建持久化数据目录 %q: %w", config.Storage, err)
	}
	settingsFile := filepath.Join(config.Storage, "settings.json")
	preferences, err := settings.Open(settingsFile)
	if err != nil {
		return fmt.Errorf("加载设置 %q: %w", settingsFile, err)
	}
	mark := preferences.BypassMark()
	var dashboard *webui.Server
	check := func(network, address string) error {
		if dashboard != nil {
			return dashboard.CheckDestination(network, address)
		}
		return nil
	}
	dialer := outbound.NewMarkedDialer(mark, check)
	routes, err := router.Open(config.Storage, dialer, func(u *url.URL, dialer outbound.Dialer) (outbound.Outbound, error) {
		return newUpstream(u, dialer, check)
	})
	if err != nil {
		return err
	}

	manager := monitor.New()
	server, err := mixed.Listen(config.Listen, preferences.ProxyPolicy)
	if err != nil {
		return err
	}
	defer server.Close()

	if config.WebUI != "" {
		restore := manager.Logs.Capture()
		defer restore()
		dashboard, err = webui.New(config.WebUI, manager, server.Address(), routes, preferences)
		if err != nil {
			return err
		}
		defer dashboard.Close()
	}
	handler := session.New(routes, manager)

	device := tun.DeviceConfig{Name: "xtun", MTU: 1500}
	file, err := device.OpenWithOffload()
	if err != nil {
		return err
	}
	virtual := tun.New(file, device.MTU)
	defer virtual.Close()
	link, err := device.Configure()
	if err != nil {
		return err
	}
	controller := control.Controller{TUNIndex: link.Attrs().Index, BypassMark: mark}
	if dashboard != nil {
		controller.OnSync = dashboard.SetNetworkTopology
	}
	group, ctx := errgroup.WithContext(ctx)
	if dashboard != nil {
		group.Go(func() error { return dashboard.Run(ctx) })
	}
	group.Go(func() error { return controller.Run(ctx) })
	group.Go(func() error { return server.Run(ctx, handler) })
	group.Go(func() error { return virtual.Run(ctx, handler) })
	return group.Wait()
}
