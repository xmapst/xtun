package control

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xtun/internal/kern"
)

type hook struct {
	index   int
	ingress bool
}

func (h hook) parent() uint32 {
	if h.ingress {
		return netlink.HANDLE_MIN_INGRESS
	}
	return netlink.HANDLE_MIN_EGRESS
}

func (h hook) qdisc() *netlink.GenericQdisc {
	return &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{LinkIndex: h.index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT},
		QdiscType:  "clsact",
	}
}

func (h hook) filters() ([]netlink.Filter, error) {
	return netlink.FilterList(&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: h.index}}, h.parent())
}

const priority = 41000
const handle = 0x7874

func (h hook) filter() (*netlink.BpfFilter, error) {
	filters, err := h.filters()
	if err != nil {
		return nil, err
	}
	for _, f := range filters {
		if b, ok := f.(*netlink.BpfFilter); ok && b.Priority == priority && b.Handle == handle &&
			b.Protocol == unix.ETH_P_ALL && (b.Chain == nil || *b.Chain == 0) {
			return b, nil
		}
	}
	return nil, nil
}

func (h hook) find(id int) (*netlink.BpfFilter, error) {
	f, err := h.filter()
	if err != nil || f == nil || f.Id != id {
		return nil, err
	}
	return f, nil
}

// previousTUN 校验已挂载的 eBPF 程序，并从其配置表读取目标接口索引。
func (h hook) previousTUN(id int, expected *ebpf.ProgramInfo) (uint32, error) {
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
	if err != nil {
		return 0, err
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil {
		return 0, err
	}
	if info.Type != ebpf.SchedCLS || info.Name != expected.Name || info.Tag == "" || info.Tag != expected.Tag {
		return 0, fmt.Errorf("已有程序 %d 与当前 xtun 程序不匹配，保留原过滤器", id)
	}
	ids, ok := info.MapIDs()
	if !ok {
		return 0, fmt.Errorf("无法读取程序 %d 的映射表", id)
	}
	for _, mapID := range ids {
		table, err := ebpf.NewMapFromID(mapID)
		if err != nil {
			return 0, err
		}
		defer table.Close()
		if table.Type() != ebpf.Array || table.MaxEntries() != 1 || table.KeySize() != 4 {
			continue
		}
		meta, err := table.Info()
		if err != nil {
			return 0, err
		}
		if meta.Name != kern.RedirectMapConfigMap {
			continue
		}
		var cfg kern.RedirectConfig
		if err := table.Lookup(uint32(0), &cfg); err != nil {
			return 0, err
		}
		return cfg.TunIfindex, nil
	}
	return 0, fmt.Errorf("程序 %d 缺少 xtun 配置表", id)
}

// replaceStale 仅在确认旧程序属于 xtun 且原 TUN 已消失时替换过滤器。
func (h hook) replaceStale(next *netlink.BpfFilter, info *ebpf.ProgramInfo) error {
	old, err := h.filter()
	if err != nil {
		return err
	}
	if old == nil || old.Name != next.Name || !old.DirectAction || old.Id <= 0 {
		return fmt.Errorf("TC 位置已被其他过滤器占用 %w", unix.EEXIST)
	}
	index, err := h.previousTUN(old.Id, info)
	if err != nil {
		return err
	}
	if index == 0 {
		return fmt.Errorf("程序 %d 尚未配置 TUN，保留原过滤器 %w", old.Id, unix.EEXIST)
	}
	_, err = netlink.LinkByIndex(int(index))
	if err == nil {
		return fmt.Errorf("程序 %d 的 TUN 索引 %d 仍存在，保留原过滤器 %w", old.Id, index, unix.EEXIST)
	}
	var missing netlink.LinkNotFoundError
	if !errors.As(err, &missing) {
		return fmt.Errorf("检查旧 TUN %d 失败 %w", index, err)
	}
	// 检查配置期间其他管理程序可能已更改挂载，再次核对程序 ID。
	current, err := h.find(old.Id)
	if err != nil {
		return err
	}
	if current == nil || current.Name != next.Name || !current.DirectAction {
		return fmt.Errorf("检查期间 TC 过滤器发生变化 %w", unix.EEXIST)
	}
	if err := netlink.FilterReplace(next); err != nil {
		return err
	}
	slog.Info("stale tc filter replaced", slog.Int("interface_index", h.index), slog.Bool("ingress", h.ingress),
		slog.Int("old_program_id", old.Id), slog.Int("old_tun_index", int(index)), slog.Int("priority", priority))
	return nil
}

func (m *BPFManager) ensure(h hook) (bool, error) {
	if id, ok := m.active[h]; ok {
		f, err := h.find(id)
		if err != nil {
			return false, err
		}
		if f != nil {
			return false, nil
		}
		delete(m.active, h)
		delete(m.qdiscs, h.index)
	}
	prog, name := m.objects.TcWanEgress, "xtun_wan"
	if h.ingress {
		prog, name = m.objects.TcLanIngress, "xtun_lan"
	}
	info, err := prog.Info()
	if err != nil {
		return false, err
	}
	id, ok := info.ID()
	if !ok {
		return false, fmt.Errorf("网卡 %d 无法获取程序标识", h.index)
	}
	if err = netlink.QdiscAdd(h.qdisc()); err == nil {
		m.qdiscs[h.index] = true
	} else if !errors.Is(err, unix.EEXIST) {
		return false, err
	}
	f := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{LinkIndex: h.index, Parent: h.parent(), Priority: priority, Protocol: unix.ETH_P_ALL, Handle: handle},
		Name:        name, Fd: prog.FD(), DirectAction: true,
	}
	if err = netlink.FilterAdd(f); errors.Is(err, unix.EEXIST) {
		err = h.replaceStale(f, info)
	}
	if err != nil {
		slog.Error("tc filter attach failed", slog.Int("interface_index", h.index), slog.Bool("ingress", h.ingress),
			slog.Int("priority", priority), slog.Int("handle", handle), slog.String("error", err.Error()))
		return false, fmt.Errorf("TC ingress=%t priority=%d handle=%#x %w", h.ingress, priority, handle, err)
	}
	m.active[h] = int(id)
	slog.Info("tc filter attached", slog.Int("interface_index", h.index), slog.Bool("ingress", h.ingress),
		slog.Int("program_id", int(id)), slog.Int("priority", priority))
	return true, nil
}

func (m *BPFManager) detach(h hook) error {
	id, ok := m.active[h]
	if !ok {
		return nil
	}
	f, err := h.find(id)
	if err == nil && f != nil {
		err = netlink.FilterDel(f)
	}
	if err != nil && !errors.Is(err, unix.ENODEV) && !errors.Is(err, unix.ENOENT) {
		return err
	}
	delete(m.active, h)
	slog.Debug("tc filter released", slog.Int("interface_index", h.index), slog.Bool("ingress", h.ingress),
		slog.Int("program_id", id))
	return nil
}

// releaseUnused 仅清理本实例创建且两个方向均无过滤器的 clsact 队列。
func (m *BPFManager) releaseUnused() error {
	var result error
	for index := range m.qdiscs {
		in, out := hook{index, true}, hook{index, false}
		if m.active[in] != 0 || m.active[out] != 0 {
			continue
		}
		a, err := in.filters()
		var b []netlink.Filter
		if err == nil {
			b, err = out.filters()
		}
		if err == nil && len(a)+len(b) == 0 {
			err = netlink.QdiscDel(in.qdisc())
		}
		if err != nil && !errors.Is(err, unix.ENODEV) && !errors.Is(err, unix.ENOENT) {
			result = errors.Join(result, err)
			continue
		}
		delete(m.qdiscs, index)
	}
	return result
}
