// Package control 监控 Linux 网络拓扑并同步 TC 挂载和 eBPF 配置。
package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// Controller 配置透明入口的 TUN、网卡和防环路标记。
type Controller struct {
	TUNIndex   int
	BypassMark uint32
	Interfaces InterfaceSelection
	// OnSync 接收已成功应用的拓扑快照。
	OnSync func(NetworkTopology)
}

// Run 在首次同步后监听网络变化，退出时释放本次运行持有的资源。
func (c Controller) Run(parent context.Context) (err error) {
	if c.TUNIndex <= 0 || c.BypassMark == 0 {
		return errors.New("无效的设备索引或防环路标记")
	}
	if parent.Err() != nil {
		return nil
	}
	var manager BPFManager
	if err = manager.load(); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, manager.Close()) }()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var watcher RouteWatcher
	if err = watcher.subscribe(ctx); err != nil {
		return fmt.Errorf("订阅网络状态失败 %w", err)
	}
	detector := NetDetector{TUNIndex: c.TUNIndex, Interfaces: c.Interfaces}
	reload := func() error {
		next, err := detector.detect()
		if err != nil {
			return err
		}
		if err = manager.apply(c, next); err != nil {
			return err
		}
		if c.OnSync != nil {
			c.OnSync(next.snapshot(c.TUNIndex))
		}
		slog.Info("network configuration synced", slog.Int("wan_index", next.wan), slog.Any("lan_indices", next.lan),
			slog.Int("tun_index", c.TUNIndex), slog.Bool("wan_has_mac", next.hasMAC),
			slog.Uint64("bypass_mark", uint64(c.BypassMark)), slog.Int("local_addresses", len(next.local)))
		if len(next.missingLAN) != 0 {
			slog.Debug("waiting for LAN interfaces", slog.Any("interfaces", next.missingLAN))
		}
		return nil
	}
	if err = reload(); err != nil {
		return fmt.Errorf("初始化网络状态失败 %w", err)
	}
	return watcher.watch(ctx, reload)
}
