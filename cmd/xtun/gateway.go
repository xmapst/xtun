package main

import (
	"context"
	"os"

	"golang.org/x/sync/errgroup"

	"github.com/xmapst/xtun/internal/control"
	"github.com/xmapst/xtun/internal/inbound/mixed"
	"github.com/xmapst/xtun/internal/inbound/tun"
	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/session"
	"github.com/xmapst/xtun/internal/webui"
)

const bypassMark = 0x100

type gateway struct {
	listen         string
	logFile        string
	trustedProxies []string
	webui          string
}

func (g gateway) run(ctx context.Context) error {
	dialer := outbound.NewDirectDialer(bypassMark)

	var manager *monitor.Manager
	var dashboard *webui.Server
	if g.webui != "" {
		manager = monitor.New()
		restore := manager.Logs.Capture()
		defer restore()
		var err error
		dashboard, err = webui.New(g.webui, os.Getenv("XTUN_WEBUI_SECRET"), manager)
		if err != nil {
			return err
		}
		defer dashboard.Close()
		dialer.CheckDestination = dashboard.CheckDestination
	}
	handler := session.New(dialer, manager)
	server, err := mixed.New(g.listen, g.trustedProxies...)
	if err != nil {
		return err
	}
	defer server.Close()

	device := tun.DeviceConfig{Name: "xtun", MTU: 1500}
	file, err := device.Open()
	if err != nil {
		return err
	}
	virtual := tun.New(file, device.MTU)
	defer virtual.Close()
	link, err := device.Configure()
	if err != nil {
		return err
	}
	controller := control.Controller{TUNIndex: link.Attrs().Index, BypassMark: bypassMark}
	group, ctx := errgroup.WithContext(ctx)
	if dashboard != nil {
		group.Go(func() error { return dashboard.Run(ctx) })
	}
	group.Go(func() error { return controller.Run(ctx) })
	group.Go(func() error { return server.Run(ctx, handler) })
	group.Go(func() error { return virtual.Run(ctx, handler) })
	return group.Wait()
}
