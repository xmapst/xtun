package control

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// NetDetector 每次从一份链路、地址和路由快照推导目标拓扑。
type NetDetector struct {
	TUNIndex   int
	Interfaces InterfaceSelection
}

type topology struct {
	wan        int
	hasMAC     bool
	lan        []int
	local      []netip.Addr
	names      map[int]string
	missingLAN []string
}

// NetworkInterface 标识一个 Linux 接口及 xtun 在其上挂载的 TC 方向。
type NetworkInterface struct {
	Index int      `json:"index"`
	Name  string   `json:"name"`
	TC    []string `json:"tc,omitempty"`
}

// NetworkTopology 描述最近一次成功同步的透明入口配置。
type NetworkTopology struct {
	Local      []netip.Addr       `json:"-"`
	Updated    time.Time          `json:"updated"`
	TUN        NetworkInterface   `json:"tun"`
	WAN        NetworkInterface   `json:"wan"`
	LAN        []NetworkInterface `json:"lan"`
	MissingLAN []string           `json:"missing_lan,omitempty"`
}

func (t topology) snapshot(tunIndex int) NetworkTopology {
	snapshot := NetworkTopology{
		Local:      t.local,
		Updated:    time.Now(),
		TUN:        NetworkInterface{Index: tunIndex, Name: t.names[tunIndex]},
		WAN:        NetworkInterface{Index: t.wan, Name: t.names[t.wan], TC: []string{"ingress", "egress"}},
		LAN:        make([]NetworkInterface, 0, len(t.lan)),
		MissingLAN: slices.Clone(t.missingLAN),
	}
	for _, index := range t.lan {
		snapshot.LAN = append(snapshot.LAN, NetworkInterface{Index: index, Name: t.names[index], TC: []string{"ingress"}})
	}
	return snapshot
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

func (d NetDetector) available(a *netlink.LinkAttrs) bool {
	return a != nil && a.Index != d.TUNIndex && a.Flags&net.FlagUp != 0 &&
		a.Flags&net.FlagLoopback == 0 && a.Name != "lo" && a.OperState != netlink.OperDown
}

func (d NetDetector) eligible(a *netlink.LinkAttrs) bool {
	if !d.available(a) {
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
	byName := make(map[string]*netlink.LinkAttrs, len(links))
	next := topology{names: make(map[int]string, len(links))}
	for _, link := range links {
		a := link.Attrs()
		byIndex[a.Index] = a
		byName[a.Name] = a
		next.names[a.Index] = a.Name
	}
	wan := byName[d.Interfaces.wan]
	if d.Interfaces.wan == "" {
		wan = d.autoWAN(byIndex, routes)
		if wan == nil {
			return topology{}, errors.New("主路由表中没有可用默认路由")
		}
	} else if !d.available(wan) {
		return topology{}, fmt.Errorf("指定的 WAN 接口 %q 不可用", d.Interfaces.wan)
	}
	next.wan, next.hasMAC = wan.Index, wan.EncapType == "ether"
	private := make(map[int]bool)
	for _, addr := range addresses {
		if addr.IPNet == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(addr.IPNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		next.local = append(next.local, ip)
		if ip.Is4() && ip.IsPrivate() {
			private[addr.LinkIndex] = true
		}
	}
	if d.Interfaces.lan != nil {
		for _, name := range d.Interfaces.lan {
			a := byName[name]
			if d.available(a) && a.EncapType == "ether" {
				next.lan = append(next.lan, a.Index)
			} else {
				next.missingLAN = append(next.missingLAN, name)
			}
		}
	} else {
		excluded := make(map[int]bool)
		for a := wan; a != nil && !excluded[a.Index]; a = byIndex[a.ParentIndex] {
			excluded[a.Index] = true
		}
		for _, a := range byIndex {
			if !excluded[a.Index] && private[a.Index] && a.MasterIndex == 0 && a.EncapType == "ether" && d.eligible(a) {
				next.lan = append(next.lan, a.Index)
			}
		}
	}
	sort.Ints(next.lan)
	return next, nil
}

func (d NetDetector) autoWAN(links map[int]*netlink.LinkAttrs, routes []netlink.Route) *netlink.LinkAttrs {
	var wan *netlink.LinkAttrs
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
		a := links[route.LinkIndex]
		if !d.eligible(a) || slices.Contains(d.Interfaces.lan, a.Name) {
			continue
		}
		if wan != nil && (route.Priority > metric || route.Priority == metric && a.Index >= wan.Index) {
			continue
		}
		wan, metric = a, route.Priority
	}
	return wan
}
