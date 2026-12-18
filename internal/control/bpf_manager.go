package control

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/xmapst/xtun/internal/kern"
)

// BPFManager 由控制面事件循环独占，管理嵌入对象和本实例创建的挂载。
type BPFManager struct {
	trace   uint32
	objects kern.RedirectObjects
	local   map[netip.Addr]bool
	active  map[hook]int
	qdiscs  map[int]bool
}

func (m *BPFManager) load() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("设置内存锁定额度失败 %w", err)
	}
	if err := kern.LoadRedirectObjects(&m.objects, nil); err != nil {
		return fmt.Errorf("加载内嵌 eBPF 失败 %w", err)
	}
	m.local = make(map[netip.Addr]bool)
	m.active = make(map[hook]int)
	m.qdiscs = make(map[int]bool)
	return nil
}

func (m *BPFManager) configureDirect(extra []netip.Prefix) error {
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8"} {
		if err := m.SetDirect(netip.MustParsePrefix(cidr), true); err != nil {
			return err
		}
	}
	for _, entry := range extra {
		if err := m.SetDirect(entry, true); err != nil {
			return err
		}
	}
	return nil
}

// SetDirect 根据 enabled 将网段加入直连表或从中移除。
func (m *BPFManager) SetDirect(prefix netip.Prefix, enabled bool) error {
	if !prefix.IsValid() {
		return errors.New("直连网段无效")
	}
	key := kern.RedirectLpmKey{Prefixlen: uint32(prefix.Bits())}
	copy(key.Addr[:], prefix.Masked().Addr().AsSlice())
	if enabled {
		return m.objects.DirectCidrMap.Put(key, uint8(1))
	}
	err := m.objects.DirectCidrMap.Delete(key)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (m *BPFManager) ipKey(ip netip.Addr) kern.RedirectIpKey {
	key := kern.RedirectIpKey{Family: 6}
	if ip.Is4() {
		key.Family = 4
	}
	copy(key.Addr[:], ip.AsSlice())
	return key
}

// syncLocal 先写入新增地址再删除失效地址，避免刷新期间清空本机地址表。
func (m *BPFManager) syncLocal(ips []netip.Addr) error {
	next := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		next[ip] = true
		if !m.local[ip] {
			if err := m.objects.LocalIpMap.Put(m.ipKey(ip), uint8(1)); err != nil {
				return err
			}
			m.local[ip] = true
		}
	}
	for ip := range m.local {
		if !next[ip] {
			if err := m.objects.LocalIpMap.Delete(m.ipKey(ip)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
			delete(m.local, ip)
		}
	}
	return nil
}

func (m *BPFManager) apply(c Controller, t topology) (err error) {
	if err = m.syncLocal(t.local); err != nil {
		return err
	}
	cfg := kern.RedirectConfig{Trace: m.trace, TunIfindex: uint32(c.TUNIndex), BypassMark: c.BypassMark, WanIfindex: uint32(t.wan)}
	if t.hasMAC {
		cfg.WanHasMac = 1
	}
	desired := map[hook]bool{{index: t.wan}: true, {index: t.wan, ingress: true}: true}
	for _, index := range t.lan {
		desired[hook{index: index, ingress: true}] = true
	}
	var added []hook
	committed := false
	defer func() {
		if !committed {
			for _, h := range added {
				err = errors.Join(err, m.detach(h))
			}
		}
		err = errors.Join(err, m.releaseUnused())
	}()
	for h := range desired {
		created, e := m.ensure(h)
		if e != nil {
			return fmt.Errorf("挂载网卡 %d 失败 %w", h.index, e)
		}
		if created {
			added = append(added, h)
		}
	}
	if err = m.objects.ConfigMap.Put(uint32(0), cfg); err != nil {
		return err
	}
	committed = true
	for h := range m.active {
		if !desired[h] {
			err = errors.Join(err, m.detach(h))
		}
	}
	return err
}

// Close 移除仍由本实例持有的 TC 过滤器并释放 eBPF 对象。
func (m *BPFManager) Close() error {
	var err error
	for h := range m.active {
		err = errors.Join(err, m.detach(h))
	}
	return errors.Join(err, m.releaseUnused(), m.objects.Close())
}
