package control

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/vishvananda/netlink"
)

// RouteWatcher 合并链路、地址和路由变更事件，并在刷新失败后安排重试。
type RouteWatcher struct {
	routes chan netlink.RouteUpdate
	links  chan netlink.LinkUpdate
	addrs  chan netlink.AddrUpdate
}

func (w *RouteWatcher) subscribe(ctx context.Context) error {
	w.routes = make(chan netlink.RouteUpdate, 64)
	w.links = make(chan netlink.LinkUpdate, 64)
	w.addrs = make(chan netlink.AddrUpdate, 64)
	if err := netlink.RouteSubscribe(w.routes, ctx.Done()); err != nil {
		return err
	}
	if err := netlink.LinkSubscribe(w.links, ctx.Done()); err != nil {
		return err
	}
	return netlink.AddrSubscribe(w.addrs, ctx.Done())
}

func (w *RouteWatcher) watch(ctx context.Context, reload func() error) error {
	var pending <-chan time.Time
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		var ok bool
		select {
		case <-ctx.Done():
			return nil
		case _, ok = <-w.links:
		case _, ok = <-w.routes:
		case _, ok = <-w.addrs:
		case <-pending:
			pending = nil
			if ctx.Err() != nil {
				return nil
			}
			if err := reload(); err != nil {
				slog.Warn("network refresh failed", slog.Duration("retry_after", time.Second), slog.String("error", err.Error()))
				timer.Reset(time.Second)
				pending = timer.C
			}
			continue
		}
		if !ok {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("网络事件订阅意外关闭")
		}
		if pending == nil {
			timer.Reset(200 * time.Millisecond)
			pending = timer.C
		}
	}
}
