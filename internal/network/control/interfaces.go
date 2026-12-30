package control

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"
)

// InterfaceSelection 指定透明入口使用的网卡。零值自动探测 WAN 和 LAN。
type InterfaceSelection struct {
	wan string
	lan []string
}

// ParseInterfaces 解析 WAN 接口名和逗号分隔的 LAN 接口名。
// "auto" 启用自动探测，LAN 的 "none" 禁用 LAN 挂载。
// 显式指定的 WAN 接口已覆盖 ingress，解析时会从额外 LAN 列表中移除。
func ParseInterfaces(wan, lan string) (InterfaceSelection, error) {
	var selection InterfaceSelection
	wan = strings.TrimSpace(wan)
	if wan != "" && wan != "auto" {
		if !validInterfaceName(wan) {
			return selection, fmt.Errorf("无效的 WAN 接口名 %q", wan)
		}
		selection.wan = wan
	}
	switch strings.TrimSpace(lan) {
	case "", "auto":
		return selection, nil
	case "none":
		selection.lan = []string{}
		return selection, nil
	}
	selection.lan = []string{}
	for name := range strings.SplitSeq(lan, ",") {
		name = strings.TrimSpace(name)
		if !validInterfaceName(name) || slices.Contains(selection.lan, name) {
			return InterfaceSelection{}, fmt.Errorf("无效或重复的 LAN 接口名 %q", name)
		}
		if name != selection.wan {
			selection.lan = append(selection.lan, name)
		}
	}
	return selection, nil
}

func validInterfaceName(name string) bool {
	return name != "" && len(name) < unix.IFNAMSIZ && name != "." && name != ".." &&
		name != "lo" && name != "xtun" && !strings.ContainsAny(name, "/:\x00") &&
		!strings.ContainsFunc(name, unicode.IsSpace)
}
