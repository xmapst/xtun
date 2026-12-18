package control

import (
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// NetDetector 每次从一份链路、地址和路由快照推导目标拓扑。
type NetDetector struct{ TUNIndex int }

type topology struct {
	wan    int
	hasMAC bool
	lan    []int
	local  []netip.Addr
}

func (d NetDetector) detect() (topology, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return topology{}, err
	}
	addresses, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return topology{}, err
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return topology{}, err
	}
	return d.selectLinks(links, addresses, routes)
}

func (d NetDetector) eligible(a *netlink.LinkAttrs) bool {
	if a.Index == d.TUNIndex || a.Flags&net.FlagUp == 0 || a.Flags&net.FlagLoopback != 0 || a.Name == "lo" || a.OperState == netlink.OperDown {
		return false
	}
	for _, prefix := range []string{"docker", "veth", "virbr"} {
		if strings.HasPrefix(a.Name, prefix) {
			return false
		}
	}
	return true
}

func (d NetDetector) selectLinks(links []netlink.Link, addresses []netlink.Addr, routes []netlink.Route) (topology, error) {
	byIndex := make(map[int]*netlink.LinkAttrs, len(links))
	for _, link := range links {
		a := link.Attrs()
		byIndex[a.Index] = a
	}
	var next topology
	var metric int
	for _, route := range routes {
		if route.Table != unix.RT_TABLE_MAIN || route.Type != unix.RTN_UNICAST {
			continue
		}
		if route.Dst != nil {
			bits, total := route.Dst.Mask.Size()
			if bits != 0 || total == 0 {
				continue
			}
		}
		a := byIndex[route.LinkIndex]
		if a == nil || !d.eligible(a) {
			continue
		}
		if next.wan != 0 && (route.Priority > metric || route.Priority == metric && a.Index >= next.wan) {
			continue
		}
		next.wan, metric = a.Index, route.Priority
		next.hasMAC = a.EncapType == "ether"
	}
	if next.wan == 0 {
		return topology{}, errors.New("主路由表中没有可用默认路由")
	}
	excluded := make(map[int]bool)
	for a := byIndex[next.wan]; a != nil && !excluded[a.Index]; a = byIndex[a.ParentIndex] {
		excluded[a.Index] = true
	}
	// 先收集所有本机地址，再单独筛选可挂载的 LAN。
	private := make(map[int]bool)
	for _, addr := range addresses {
		if addr.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		next.local = append(next.local, ip)
		if ip.Is4() && ip.IsPrivate() {
			private[addr.LinkIndex] = true
		}
	}
	for _, link := range links {
		a := link.Attrs()
		if !excluded[a.Index] && private[a.Index] && a.MasterIndex == 0 && a.EncapType == "ether" && d.eligible(a) {
			next.lan = append(next.lan, a.Index)
		}
	}
	return next, nil
}
