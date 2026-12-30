// Package gateway 组装并运行 xtun 的代理、管理端和网络控制器。
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sync"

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

// Config 指定监听地址、配置目录和透明入口的网卡。
type Config struct {
	Listen  string
	WebUI   string
	Storage string
	WAN     string
	LAN     string
}

func (config Config) load(check outbound.CheckDestination) (*settings.Store, *router.Store, error) {
	dir := config.Storage
	if dir == "" {
		return nil, nil, errors.New("持久化数据目录不能为空")
	}
	settingsFile := filepath.Join(dir, "settings.json")
	preferences, err := settings.Open(settingsFile)
	if err != nil {
		return nil, nil, fmt.Errorf("加载设置 %q: %w", settingsFile, err)
	}
	dialer := outbound.NewMarkedDialer(preferences.BypassMark(), check)
	routes, err := router.Open(dir, dialer, func(u *url.URL, dialer outbound.Dialer) (outbound.Outbound, error) {
		return newUpstream(u, dialer, check)
	})
	return preferences, routes, err
}

// ValidateConfig 校验接口选择参数及已保存的配置，无需启动监听器或挂载 TC。
func ValidateConfig(config Config) error {
	if _, err := control.ParseInterfaces(config.WAN, config.LAN); err != nil {
		return err
	}
	_, _, err := config.load(nil)
	return err
}

// Run 启动网关并等待组件退出。
func Run(ctx context.Context, config Config) error {
	interfaces, err := control.ParseInterfaces(config.WAN, config.LAN)
	if err != nil {
		return err
	}
	if config.Storage == "" {
		return errors.New("持久化数据目录不能为空")
	}
	if err := os.MkdirAll(config.Storage, 0700); err != nil {
		return fmt.Errorf("创建持久化数据目录 %q: %w", config.Storage, err)
	}
	var dashboard *webui.Server
	check := func(network, address string) error {
		if dashboard != nil {
			return dashboard.CheckDestination(network, address)
		}
		return nil
	}
	preferences, routes, err := config.load(check)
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
	networkReady := make(chan struct{})
	firstSync := sync.OnceFunc(func() { close(networkReady) })
	controller := control.Controller{
		TUNIndex: link.Attrs().Index, BypassMark: preferences.BypassMark(), Interfaces: interfaces,
		OnSync: func(topology control.NetworkTopology) {
			if dashboard != nil {
				dashboard.SetNetworkTopology(topology)
			}
			firstSync()
		},
	}
	group, ctx := errgroup.WithContext(ctx)
	if dashboard != nil {
		group.Go(func() error { return dashboard.Run(ctx) })
	}
	group.Go(func() error { return server.Run(ctx, handler) })
	group.Go(func() error { return virtual.Run(ctx, handler) })
	group.Go(func() error {
		select {
		case <-ctx.Done():
			return nil
		case <-virtual.Started():
			return controller.Run(ctx)
		}
	})
	group.Go(func() error {
		select {
		case <-ctx.Done():
			return nil
		case <-networkReady:
			if ctx.Err() != nil {
				return nil
			}
			if err := notifyReady(os.Getenv("NOTIFY_SOCKET")); err != nil {
				return fmt.Errorf("发送 systemd 就绪通知: %w", err)
			}
			slog.Info("gateway ready")
			return nil
		}
	})
	return group.Wait()
}
