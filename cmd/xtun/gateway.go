package main

import (
	"context"

	"golang.org/x/sync/errgroup"

	"github.com/xmapst/xtun/internal/control"
	"github.com/xmapst/xtun/internal/inbound/mixed"
	"github.com/xmapst/xtun/internal/inbound/tun"
	"github.com/xmapst/xtun/internal/monitor"
	"github.com/xmapst/xtun/internal/outbound"
	"github.com/xmapst/xtun/internal/session"
	"github.com/xmapst/xtun/internal/webui"
)

type gateway struct {
	listen         string
	logFile        string
	bypassMark     uint32
	trustedProxies []string
	webui          string
}

func (g gateway) run(ctx context.Context) error {
	dialer := outbound.NewDirectDialer(int(g.bypassMark))

	manager := monitor.New()
	server, err := mixed.New(g.listen, g.trustedProxies...)
	if err != nil {
		return err
	}
	defer server.Close()

	var dashboard *webui.Server
	if g.webui != "" {
		restore := manager.Logs.Capture()
		defer restore()
		dashboard, err = webui.New(g.webui, manager, server.Address())
		if err != nil {
			return err
		}
		defer dashboard.Close()
		dialer.CheckDestination = dashboard.CheckDestination
	}
	handler := session.New(dialer, manager, "default", "1")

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
	controller := control.Controller{TUNIndex: link.Attrs().Index, BypassMark: g.bypassMark}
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
