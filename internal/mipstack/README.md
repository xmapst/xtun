# MIPS 用户态 IP 协议栈

MIPS 是 xtun 使用的用户态 IP 协议栈。它收发任意三层链路上的完整 IPv4 和 IPv6 报文，并提供遵循 Go 标准接口的 TCP、UDP 和 IP 协议套接字。MIPS 仅依赖 Go 标准库，无需 cgo。amd64 上的大块 Internet 校验和运算使用 SSE2 汇编。其他架构以及带 `-tags purego` 的构建使用 Go 实现。

MIPS 与具体链路、路由策略和二层邻居实现解耦。集成方负责路由准入和报文交付。

## 用法

```go
package main

import (
    "context"
    "net/netip"

    "github.com/xmapst/xtun/internal/mipstack"
)

func open(ctx context.Context, local netip.Prefix, destination netip.AddrPort) error {
    stack, err := mipstack.New(mipstack.Config{
        LocalAddresses: []netip.Prefix{local},
        MTU:            1500,
        TCP: mipstack.TCPSocketDefaults{
            CongestionControl: mipstack.CongestionControlCUBIC,
        },
    })
    if err != nil {
        return err
    }
    defer stack.Close()
    if err = stack.Start(); err != nil {
        return err
    }

    connection, err := stack.DialTCP(ctx, "tcp", netip.AddrPort{}, destination)
    if err != nil {
        return err
    }
    return connection.Close()
}
```

`Stack.Write` 将完整的入站 IP 报文交给协议栈，`Stack.Read` 取出交由链路发送的完整出站 IP 报文。

```go
_, err := stack.Write([][]byte{inboundPacket}, 0)

buffer := make([]byte, 65535)
sizes := []int{0}
_, err = stack.Read([][]byte{buffer}, sizes, 0)
outboundPacket := buffer[:sizes[0]]
```

报文接口采用常见的用户态 TUN 批处理约定。`Read` 阻塞等待首个报文，再读取当前队列中的其余报文，单次最多写入 64 个报文到调用者提供的缓冲区。`BatchSize` 返回这个上限。`Write` 消费入站批次里的所有报文。`Start` 可以重复调用。`Close` 永久关闭协议栈，解除正在等待的报文和套接字操作。它发布关闭状态、启动有序关停并清空协议栈持有的队列和缓存后即返回。TCP actor 在收到取消信号后释放各自持有的缓冲区，用户提供的转发处理函数也可以在 `Close` 返回后结束。

`WritePacketsTo` 将排队的出站报文直接交给面向报文的 `io.Writer`，每次调用 writer 传入一个报文，批次上限与 `Read` 相同。关停时，集成设备必须能解除自身阻塞的写操作。

`WritePacketBatchTo` 将队列中的报文借给同步处理函数，一次最多处理 `BatchSize` 个。处理函数返回后，协议栈回收本批报文及队列槽位。Linux TUN 适配器可以用此接口将同一流中相邻且首部兼容的 TCP 段合并为一次 GSO 写入。其他报文逐个写入，内核不支持 virtio 报文头时使用普通 TUN。

`Read` 要求 `sizes` 的长度至少等于缓冲区切片的长度，并在每个缓冲区中使用相同的起始偏移 `offset`。只有返回数量以内的 `sizes` 条目有效，后续条目保持原值。`Read` 和 `Write` 遇到后续缓冲区错误时，返回此前连续成功处理的报文数量，符合 wireguard-go 报文设备循环的约定。目标缓冲区过短时，`Read` 消费并丢弃该报文，随后返回 `io.ErrShortBuffer`。`Write` 收到的无效、不属于当前协议栈或不支持的报文计入丢包统计，也计入已消费数量。组合式 WireGuard 设备的 Bind 批次可能更大，因此 `Write` 和 `Read` 都接受长度超过 `BatchSize` 的缓冲区切片，其中 `Read` 仍最多返回 64 个报文。

`Read` 和 `Write` 支持并发调用，同一方法也可以同时由多方调用。并发调用的处理和完成顺序没有保证，每个排队的出站报文至多分配给一次 `Read`。方法返回后，调用者可以立即复用 `Write` 的输入缓冲区或 `Read` 的目标缓冲区。

出站链路队列采用基于字节数的赤字轮询，参照 Linux `sch_fq` 对本机流量的调度。新流获得有限的初始额度，活跃流按字节额度轮转，使短 UDP 或 ICMP 交换无须等大批 TCP 报文全部发完。TCP 发送节奏（pacing）由连接管理，调度器只从 TCP actor 已允许发送的报文中选择。回环交付没有外部链路的串行瓶颈，采用先进先出。

固定容量的链路队列被已入队报文占满时，入队策略按流分配容量，避免先到的大流量占满队列，阻碍后续 UDP、IP 和控制流量进入调度队列。

链路队列容量有限。如果停止调用 `Stack.Read`，TCP 会保留待发的协议输出，直到队列恢复容量。期间 TCP actor 仍可响应事件，流式写入仍受发送缓冲区和截止时间限制。UDP 和 IP 套接字写入只立即尝试入队一次。单播输出或待发往外部链路的非单播副本入队失败时，默认静默丢弃。启用 `ReceiveErrors` 时返回 `ENOBUFS`。接收侧的组播和广播回环副本独立地尽力交付。尽力发送的控制报文可能挤出队列中的报文，也可能被丢弃。`Stack.Write` 会直接返回，无须等待出站队列腾出容量。套接字写入成功表示消息已被接受，生成的报文仍可能在到达 `Stack.Read` 前被丢弃。

`SetRXChecksumOffload` 将选定的 IPv4 首部、TCP、UDP、ICMP 或 IGMP 校验和验证交给可信的入站链路。`RXChecksumOffload` 返回当前策略。零值使用软件验证。只有链路提供有效的完整报文或等效的校验和保证时，才可在输入报文前配置卸载。报文格式检查、IPv6 UDP 校验和非零要求、重组后传输层校验和验证以及公开编解码接口的验证仍然有效。

为便于接入用户态报文设备，`Stack` 还提供 `MTU`、`Name` 和 `BatchSize`。`LocalAddresses` 按配置顺序返回所有地址的独立快照。操作系统文件描述符以及元素类型来自其他包的事件通道由集成适配器提供，使 MIPS 继续仅依赖标准库。

## 报文编解码

`ParseIPPacket` 验证一个完整的 IPv4 或 IPv6 线格式报文（也可以是单个分片），并返回零拷贝的 `IPPacket` 视图。需要跨分片重组时，可交给 `IPPacketReassembly` 或 `Stack`。它的 `TCPSegment`、`UDPDatagram` 和 `ICMPMessage` 方法验证最终的上层协议和校验和，只在报文未分片或已重组时返回对应的协议值。解析出的选项和载荷切片引用输入报文。若输入存储不归调用者所有，修改数据前必须先复制或替换切片。

以上四种类型都可以用 `MarshalBinary` 和 `AppendBinary` 编码为线格式。在所有受支持的 Go 版本上，它们都实现 `encoding.BinaryMarshaler`。使用 Go 1.24 或更高版本构建时，它们也实现 `encoding.BinaryAppender`，而 Go 1.20 已可直接调用 `AppendBinary`。两个方法均验证完整的值，计算本层负责的校验和，并且不保留对调用者存储的引用。`IPPacket` 计算 IPv4 首部校验和。上层校验和由 `TCPSegment`、`UDPDatagram` 或 `ICMPMessage` 计算，构造其他协议时可以使用本节末尾介绍的校验和函数。`AppendBinary` 保留目标切片已有的前缀，支持输出与借用的选项或载荷存储重叠，也可以直接追加到原始报文缓冲区的零长度切片。验证失败时，原样返回目标切片。`MarshalBinary` 与 `AppendBinary(nil)` 的语义相同。

TCP、UDP 和 ICMP 的源地址与目的地址用于确定地址族和计算伪首部校验和，返回的传输层线格式数据中不含这些地址。构造时，IPv4 映射地址会规范化为 IPv4。若收到的 IPv6 首部编码了 IPv4 映射地址，则拒绝该报文，ICMP 差错消息引用的报文也遵循这一规则。TCP 编码会清零三个未公开的保留位，并按 RFC 9293 将选项列表结束标记之后的所有字节填零。解析仍兼容 Linux 宽容的接收行为，历史上的 NS 位也可显式访问。IPv6 编码同样清零 PadN 的数据和 Fragment 首部的保留字段。解析所得的 `IPPacket` 保留接收到的原始字节。

`IPPacket.MarshalRawBinary` 和 `AppendRawBinary` 生成合法的 IP 固定首部，并把 IPv4 选项、IPv6 协议字段及载荷视为不透明的线格式数据。它们保留 IPv4 选项列表结束标记之后的填充以及 IPv6 扩展首部的保留字段，也允许协议测试使用格式错误的 IPv4 选项，以及可在线格式中表达但不符合协议语义的分片载荷。对应的 `SetRawIPv6ExtensionHeaders` 会串接已识别的扩展首部描述符，跳过对格式、顺序、唯一性、选项及分片语义的验证。这些方法始终生成合法的固定首部，测试非法固定首部时可在调用者拥有的编码结果上修改。自动源端分片仍由严格验证的 `MarshalFragments` 负责，故意构造的无效分片可以逐个编码或修改。

IPv4 选项解析也遵循 Linux 对选项列表结束标记（EOL）的处理方式。`IPPacket.IPv4Options` 保留结束标记后的接收字节，结构化遍历在标记处停止。严格编码写入规范的零填充，原始编码保留提供的完整选项区。

`ICMPMessage.IsEchoRequest` 和 `IsEchoReply` 识别完整的 IPv4 或 IPv6 Echo 消息。`Echo` 返回标识符、序列号和借用的载荷视图。`SetEchoRequest` 和 `SetEchoReply` 分别构造请求和应答，载荷由构造结果独立持有。`EchoReply` 使用调用者选定的源地址，从现有请求构造零拷贝的应答值。组播、广播和任播目的地址不能直接作为应答源地址，因此调用者必须显式指定。`EchoReply` 生成的值与请求共享 `Body`，`MarshalBinary` 和 `AppendBinary` 负责编码完整的消息并计算对应地址族的校验和。

`ICMPMessage.IsError` 识别各地址族在接收时接受的差错类型，包括未知的 ICMPv6 差错类型，以及任意 Code 值的 Packet Too Big。`ICMPMessage.ICMPError` 验证可用的引用报文结构，返回地址、协议、TCP 或 UDP 端口、路径 MTU 和参数指针。引用的报文与载荷切片借用 `ICMPMessage.Body`。套接字交付需要保留这些数据时，会创建独立副本。IPv6 的 No Next Header 与 `IPPacket.UpperLayer` 处理一致。`QuotedPacket` 保留被忽略的尾部字节，`QuotedPayload` 为空。`ICMPError.ICMPMessage` 执行反向构造并复制已验证的引用报文，允许引用报文被截断。构造仅接受受支持的类型及代码组合，IPv6 Packet Too Big 的 Code 必须为 0。路由选择、限速、防止递归差错以及引用长度截断由发送策略处理。

导出的无类型 ICMP 常量涵盖受支持的差错子类型，以及 Echo Request 和 Echo Reply。其中包括 RFC 8883 为 IPv6 Parameter Problem 定义的处理限制代码、Destination Unreachable 的“首部过长”（Headers too long）代码，以及 RFC 9914 的 P-Route 差错。`ICMPError.Extensions` 保留 RFC 4884 对象序列，四字节 Extension Header 单独处理。`ExtensionObjects` 按顺序返回借用的 `ICMPExtensionObject` 视图，`SetExtensionObjects` 通过复制执行反向转换。未知对象和重复对象均原样保留。`ICMPExtensionObject.Pointer` 和 `SetPointer` 处理 RFC 8883 定义的扩展信息指针对象，也允许指针超出可用的引用数据。编码时填入版本和校验和，引用数据最少为 128 字节，并按地址族使用四字节或八字节对齐填充。解码时校验这些字段，RFC 4884 的 Length 字段为零时不尝试推断扩展对象。

`TCPSegment.HeaderOptions` 和 `SetHeaderOptions` 按线格式顺序读取和设置 TCP 选项。`TCPHeaderOption` 保留未知及重复选项，并提供强类型接口构造和检查 MSS、窗口扩大因子、SACK-Permitted、SACK 块与时间戳。`TCPSACKBlock` 使用可回绕的原始 32 位序列号边界。特定连接的窗口策略由连接处理。IPv4 对应的方法是 `IPv4HeaderOptions` 和 `SetIPv4HeaderOptions`，`IPv4HeaderOption` 还公开完整选项类型中的复制标志、类别和编号。IPv4 和 IPv6 选项描述符均提供强类型的 `RouterAlert` 和 `SetRouterAlert`。独立编解码器保留完整的 16 位值，协议栈的 IGMP 和 MLD 处理识别协议定义的值 0。`ProtocolIGMP` 公开 IGMP 对应的 IP 协议号。

`IPPacket.IPv6ExtensionHeaders` 和 `SetIPv6ExtensionHeaders` 读取和构造 IPv6 扩展首部链，由库生成各首部的 Next Header 链接。逐跳选项（Hop-by-Hop）和目的选项（Destination Options）首部还可通过 `IPv6ExtensionHeader.Options` 和 `SetOptions` 读写选项 TLV。设置方法复制调用者的数据，失败时保持接收者原样。解析方法返回归调用者持有的描述符，其中的数据切片借用原始线格式存储。解析会保留收到的发送方保留字段供检查，序列化则清零 PadN 数据和 Fragment 保留字段。认证首部和移动首部按不透明数据处理。它们的保留字段受完整性保护，调用者构造这两种首部时必须提供规范的字段值及匹配的完整性校验值（ICV）或校验和。

`IPPacket.Fragment` 返回借用数据的 `IPPacketFragmentView`。该视图提供以字节为单位的偏移、统一表示为 32 位的标识、更多分片（More Fragments）状态、分片的 Next Header 值，以及可分片部分的原始载荷。IPv4 的分片首部字段直接位于 `IPPacket` 上。IPv6 的八字节分片首部可通过 `IPv6ExtensionHeader.Fragment` 和 `SetFragment` 强类型访问，结构化接口中的 `Data` 不包含 Next Header。IPv6 原子分片仍可通过该视图读取，通过 `IsAtomic` 识别，`UpperLayer` 也可继续遍历。对于非原子 IPv6 分片，`IPv6ExtensionHeaders` 将 Fragment 作为最后一个描述符，将它的 Next Header 值作为 `protocol`，并直接返回剩余分片字节。一个报文在结构上至多包含一个可见的 Fragment 首部。独立分片的验证会检查可分片数据的末端位置，上限与当前分片的首部长度无关。RFC 8200 允许不同分片的首部不同，因此只有有状态重组才能使用偏移为零的分片所保留的首部。

`IPPacket.MarshalFragments` 按明确指定的三层 MTU 执行无状态源端分片。调用成功时返回完整的一组独立报文，失败时不返回部分结果。未超出 MTU 的报文编码结果与 `MarshalBinary` 相同。IPv4 使用报文现有的 Identification，遵守 DF，采用与 Linux 兼容的 NOP 填充方式保留要求复制的选项。它支持 RFC 791 的二次分片，并将原有偏移及 MF 状态计入新分片。IPv6 在 RFC 8200 定义的逐分片首部之后插入 Fragment 首部，使用调用者提供的标识。若已存在原子分片首部，则直接替换。对新数据报分片时，调用者必须按 IPv4 的源地址、目的地址和协议三元组，或 IPv6 的源地址和最终目的地址，提供满足非复用要求的标识。非原子 IPv6 分片不能再次分片。

依照 RFC 7112，IPv6 首片须包含全部可遍历的扩展首部和完整的已知上层协议首部。MTU 容纳不下上述首部时返回 `syscall.EMSGSIZE`。已知首部长度的上层协议包括 TCP、UDP、ICMP、IGMP、ESP、DCCP、SCTP、UDP-Lite，以及内层 IPv4 或 IPv6。未知的原始协议仍可分片，因为无法仅凭协议号推断其首部边界。

`IPPacketReassembly` 逐步重组一个由非原子分片组成的报文。零值可以直接使用。`Add` 复制所有需要保留的字节，调用者可立即复用输入 `IPPacket` 所借用的存储。分片允许乱序到达。被已保留分片完全覆盖的区间视为重复，重组器跳过对其载荷字节的比较，也忽略其 ECN 和首部元数据。与 Linux 一样，重复的末片可确定报文总长度，重组完成仍需其他输入触发。部分重叠或其他相关冲突会使整个重组失效。单独验证不通过的输入，或属于另一个报文的分片，均保持当前状态。成功结果独立持有所有选项和载荷，已清除非原子分片状态，重组器会复位以便再次使用。`Reset` 显式丢弃未完成的重组。此类型负责单个数据报，多数据报共用的标识表、生命周期和总容量由调用者管理，无需此类型自带时钟、goroutine、全局容量策略或 `Close`。处理实时网络报文时，`Stack` 提供这些管理策略。ECN 合并保留 CE。与 Linux 一样，混合 ECT(0) 和 ECT(1) 且没有 CE 时，使用偏移为零的分片的 ECT 值。与 Not-ECT 混用时则拒绝重组。

`IPPacket.UpperLayer` 按结构遍历 IPv6 的逐跳选项、目的选项、路由、原子分片、认证和移动首部。遇到 ESP 或未知值时停止。遇到 No Next Header 时，上层载荷为空，保留的尾部字节可从结构化扩展接口访问。AH 和移动首部的遍历只解析结构，认证等协议处理不在其范围内。AH 仍须包含完整的固定字段并满足 IPv6 的八字节对齐要求。IPv6 超大数据报（jumbogram）及所有 Jumbo Payload 选项均不受支持。非原子分片可解析和重新编码。调用 `UpperLayer` 或 TCP、UDP、ICMP 解码器前，必须由 `IPPacketReassembly` 或 `Stack` 提供完整报文。TCP、带校验和的 UDP 和 ICMPv6 解码器需要根据地址验证伪首部。由于独立解码器缺少对应的路由状态，它们会拒绝含生效的 IPv4 源路由、生效的 IPv6 Routing Header 或 Mobile IPv6 Home Address 选项的报文。ICMPv4 和未启用校验和的 IPv4 UDP 仍可解码。

协议号、TCP 标志位、TCP 和 IP 选项类型、IPv6 扩展首部标识均以无类型常量公开，可以直接赋给与线格式宽度一致的整数字段，其中包括 `ProtocolESP` 和 `ProtocolNoNextHeader`。`TCPSegment.Flags` 的类型仍为 `uint16`。构造其他上层协议时，可以使用 `InternetChecksum` 和 `IPTransportChecksum` 计算校验和。相应的 `InternetChecksumParts` 和 `IPTransportChecksumParts` 把多个片段视为逻辑连续的数据，无须先合并。空片段保持各片段之间的字节对齐关系。编解码器遵循协议栈使用的非 jumbogram IP 模型，最大长度为 65,535 字节。

## 套接字 API

- `DialTCP` 主动建立 IPv4 或 IPv6 TCP 连接。
- `ListenTCP` 在指定地址或通配地址上监听 TCP。
- `DialUDP` 创建已连接的 UDP 套接字。
- `ListenUDP` 创建未连接的 UDP 报文套接字。
- `ListenMulticastUDP` 创建可复用的通配 UDP 绑定，并加入一个 IPv4 或 IPv6 组播组。
- `DialIP` 和 `ListenIP` 分别创建已连接和未连接的 IPv4 或 IPv6 协议载荷套接字，使用 `ip4:icmp`、`ip6:ipv6-icmp`、`ip:99` 等标准网络名。
- `TCPForwarder`、`UDPForwarder`、`IPForwarder` 和 `ICMPForwarder` 处理没有其他接收者的入站流量，也可透明处理非本地目的地址。
- 导出的 `TCPConn`、`TCPListener`、`UDPConn` 和 `IPConn` 实现对应的标准库 `net` 接口。

`Stack` 和 `Dialer` 的拨号方法均返回 `net.Conn`。`Stack.ListenTCP` 和 `ListenConfig.ListenTCP` 返回 `net.Listener`，常规 UDP 和 IP 监听方法返回 `net.PacketConn`。这些接口的动态类型分别为对应的 `*TCPConn`、`*TCPListener`、`*UDPConn` 和 `*IPConn`。`TCPListener.Accept` 返回动态类型为 `*TCPConn` 的 `net.Conn`。只有调用 MIPS 特有的扩展方法时才需要类型断言。`ListenMulticastUDP` 直接返回 `*UDPConn`。

`TCPConn.SetQuickACK` 遵循 Linux 临时性的 `TCP_QUICKACK` 策略。启用时补充有限的立即 ACK 额度，退出将 ACK 捎带在应答上的模式，并安排立即发出任何待发 ACK。禁用时优先将 ACK 捎带在应答上。随后的协议事件和延迟 ACK 定时器都可以切换该模式。调用成功表示变更已提交给 TCP actor，实际确认报文由 actor 稍后交给链路。

`ListenConfig` 和 `Dialer` 的零值可直接使用，采用与 `net.ListenConfig` 和 `net.Dialer` 一致的创建时配置方式。`Options` 切片按顺序读取，只在创建时使用。`SocketOptions` 构造一组封闭的强类型选项，每个选项无需独立的顶层导出类型。下表列出创建时选项。

| 适用范围 | 选项 |
| --- | --- |
| TCP、UDP 和 IP | `ReadBuffer`、`TrafficClass`、`FlowLabel` |
| TCP 连接 | `WriteBuffer`、`KeepAlive`、`KeepAliveConfig`、`NoDelay`、`IdleTimeout`、`UserTimeout`、`CongestionControl`、`CongestionControlFactory`、`MaximumPacingRate` |
| TCP 监听套接字 | `AcceptQueue`、`SYNBacklog`，以及由接入连接继承的 TCP 连接配置 |
| UDP 和 IP | `ReceiveErrors`、`PathMTUDiscovery`、`HopLimit`、`Broadcast`、`MulticastHopLimit`、`MulticastLoopback` |
| TCP 和 UDP 监听套接字 | `ReuseAddress`、`ReusePort` |
| IP | `IPHeaderIncludedOnWrite`、`IPHeaderIncludedOnRead`、`ICMPv4Filter`、`ICMPv6Filter`、`IPv6Checksum` |

每个选项构造函数都表示显式设置，包括布尔值 `false` 和合法的数值零。每种选项都有对应的 `UnsetXxx` 构造函数，拥塞控制名称和工厂共享 `UnsetCongestionControl`。取消设置标记会清除同类选项此前的显式值，恢复相应操作的协议栈默认值。所有套接字创建操作都接受此标记，如果设置对当前操作不适用，标记将被忽略。这样便可叠加多层选项，同时区分显式禁用或设为零与未设置。

若选项对当前协议或操作不适用，创建端点前返回 `ENOPROTOOPT`。同类选项重复时，以最后一个值或取消设置标记为准。`SocketOption` 值只在创建套接字时读取，现有套接字可以在两次操作之间通过 `IPConn.SetIPHeaderIncludedOnWrite` 切换写入格式。与 Linux 原始套接字相同，切换后送达的 ICMP 差错使用该差错到达时生效的写入格式。直接调用 `Stack` 创建套接字可以沿用默认策略。

TCP 监听套接字只保留自身显式覆盖的连接配置。每个接入连接创建时读取当前 `Config.TCP` 默认值，再应用监听套接字的覆盖项，因此 `UpdateConfig` 可影响之后接入的连接，同时保留监听级配置。显式指定的 TCP 缓冲区容量也作为自动调节的上限。`AcceptQueue` 和 `SYNBacklog` 在监听绑定时确定。SYN-cookie 响应与有状态握手采用相同的接收窗口、Traffic Class 和 Flow Label 策略。

`DialTCP`、`DialUDP` 和 `DialIP` 的调用者式与较新版本 `net.Dialer` 中基于 netip 的方法一致，接收 context、网络名、本地地址及远端地址，返回 `net.Conn` 以便集成。此包仍支持使用 Go 1.20 构建。

监听方法接受标准网络名 `tcp`、`tcp4`、`tcp6`、`udp`、`udp4` 和 `udp6`。空的 `netip.Addr` 与 `net.TCPAddr` 或 `net.UDPAddr` 中的 nil IP 含义相同，表示通配地址，端口照常使用。配置了两个地址族时，使用通用网络名的通配绑定会形成一个双栈 `[::]` 端点。带 `4` 或 `6` 后缀的网络名固定选择一个地址族，并拒绝显式指定的另一地址族地址。

对于 `ip`、`ip4` 和 `ip6` 协议套接字，`ListenIP` 对空地址应用相同的规则。两个地址族均已配置时，通用的 `ip:*` 通配绑定可接收两个地址族的报文。未连接的 UDP 和 IP 套接字与标准库对应类型一致。`Read` 只读取载荷，`ReadFrom` 及消息读取接口还会返回源地址。

直接创建的 TCP 监听套接字默认启用 `ReuseAddress`，与 Go 标准库一致。直接创建的 UDP 监听套接字默认独占绑定。`ListenConfig` 可以覆盖 TCP 默认值，也可为 UDP 启用复用。两个重叠的 UDP 绑定可以并存的条件是双方均启用 `ReuseAddress` 或双方均启用 `ReusePort`。所有成员都启用 `ReusePort` 时，组内按照注册表独有密钥计算流哈希来分发报文。其他 `ReuseAddress` 组将单播交付给最近绑定的成员。TCP 只能通过 `ReusePort` 同时共享监听绑定。精确地址匹配优先于通配地址匹配。即使启用了复用，端口为零时也会分配一个不同的、尚未占用的临时端口。接入的 TCP 连接继承这两种复用策略。旧监听套接字留下的接入连接仍存活时，只有新旧套接字符合对应的 Linux 复用策略，才能重新绑定监听。

UDP 和原始 IP 套接字提供 Go `x/net/ipv4` 和 `x/net/ipv6` 组播控制的单接口版本，包括 `JoinGroup`、`LeaveGroup`、指定源的加入与离开操作、源包含与排除操作，以及通过 `SetMulticastSourceFilter` 原子设置已加入组的过滤快照。`MulticastSourceFilterExclude` 和 `MulticastSourceFilterInclude` 采用 Linux 的 `MCAST_EXCLUDE=0` 和 `MCAST_INCLUDE=1` 值。每个 `Stack` 只对应一个接入接口，调用时无需传入接口参数。

组播成员关系归创建它的套接字，套接字关闭时移除。协议栈仍在运行时，移除最后一项成员关系会安排尽力发送相应的状态变更 Report、Leave 或 Done。`Stack.Close` 永久关闭协议栈、取消待发报告及报文 I/O。关闭时链路可能已不可用，因此跳过最后一次离组发送。`JoinSourceSpecificGroup` 为首个源创建 INCLUDE 成员关系，移除最后一个源时离组。增量包含或排除操作要求已有对应模式的成员关系。关闭一个可复用的监听套接字时，同一端口上其他监听套接字的成员关系继续有效。

MIPS 实现 RFC 4604 的源特定组播（SSM）主机行为。对于 IPv4 232/8 和 IPv6 FF3x::/32，必须按指定源以 INCLUDE 模式加入。这些地址范围内的任意源加入、EXCLUDE 过滤和 EXCLUDE 增量操作都会返回 `EINVAL`。较旧的 IGMPv1/v2 或 MLDv1 Report 无法抑制待发的 SSM 报告。

`SetMulticastHopLimit` 和 `SetMulticastLoopback` 分别控制组播发送的跳数上限和回环，独立于普通单播的跳数限制。`ListenMulticastUDP` 与 `net.ListenMulticastUDP` 一致，会禁用返回的发送套接字的组播回环，其他套接字默认启用。IPv4 受限广播和已配置子网的广播会交付给符合条件的通配 UDP 和原始套接字。`SetBroadcast` 控制广播发送权限，默认开启，与受支持操作系统上的 Go UDP 和原始套接字默认行为一致。

协议栈按 RFC 9776 和 RFC 3810 维护接口级的聚合过滤状态，并根据当前查询器（querier）兼容模式发送 IGMPv1/v2/v3 或 MLDv1/v2 报告。报告包含必需的 Router Alert，长度不超链路 MTU。套接字或地址变更时，源过滤状态继续有效。IPv6 接口本地范围内的组播，以及显式将组播跳数上限设为零的报文，只在本机内交付。组播回环仍遵循各发送套接字的设置。

## 透明拦截

`Config.Promiscuous` 允许接收目的地址未列在 `LocalAddresses` 中的有效单播 IP 报文。这项策略仅作用于三层（L3）的透明接收，二层接口和 MAC 地址的接收模式保持不变。本地地址归属不受影响。普通通配套接字只接收发往已配置本地地址的报文，源地址选择只使用 `LocalAddresses`，非本地目的地址不会成为回环路由。转发器将流量交给应用处理器，MIPS 的 IP 处理范围依然局限于单条链路。

转发器和混杂接收策略各自独立。即使未开启 `Promiscuous`，转发器也始终能收到发往 `LocalAddresses`、且没有其他处理途径的流量。只有原始目的地址不属于本地时才需要开启 `Promiscuous`。启用后，普通通配套接字的接收范围保持不变，也不会自动回复非本地流量。若找不到匹配协议的转发器，协议栈静默丢弃已接收的非本地流量。

开启 `Promiscuous` 时可以将 `LocalAddresses` 留空。此时，协议栈没有可用于普通套接字绑定、源地址选择、组播或回环交付的地址。只有转发器创建的端点和转发器的回复、拒绝操作可以使用拦截到的地址作为源地址。在这种配置中，`Routes == nil` 会安装不指定源地址的 IPv4 和 IPv6 默认路由。显式配置路由切片可以限制回程目的地址。非 `nil` 的空切片仍允许拦截，需要回程路径的转发器操作会返回 `syscall.ENETUNREACH`。

`NewTCPForwarder`、`NewUDPForwarder`、`NewIPForwarder` 和 `NewICMPForwarder` 各自为相应协议注册一个兜底处理器。四个构造函数各自使用独立的选项类型，便于针对不同协议新增策略。已建立连接的元组和普通本地监听器优先匹配。TCP 请求对应一个有效的初始 SYN。处理器在新的 goroutine 中运行，允许阻塞。在决定如何处理请求之前，处理器会占用 `TCPForwarderOptions.MaxInFlight` 配额。`Accept` 阻塞直至握手完成、上下文取消或协议栈关闭。成功时返回 `TCPConn`，其 `LocalAddr` 保留原始目的地址。处理器必须等待 `Accept` 调用完成，随后即可返回。所得连接拥有独立的生命周期，也可以移交给另一个 goroutine。`Drop` 静默丢弃 SYN，`Reject` 则尽力发送符合 RFC 9293 的复位报文。SYN 重传不会触发重复的处理器调用。`Accept` 接受与 `Dialer` 相同的可变参数 `SocketOption` 连接选项，并在取得请求处置权之前验证选项。传入无效选项后仍可选择其他终结操作。

处理器返回、待处理请求因配置变化失效、所属转发器关闭，或者协议栈关闭时，`TCPForwarderRequest.Done` 通道都会关闭。即便处理器已对请求选定操作，它仍然可以感知转发器关闭，以便及时退出阻塞的工作。直接关闭转发器或调用 `Stack.Close` 都会关闭相应转发器的 `Done` 通道。转发器的 `Close` 可以在处理器、已接收端点和正在进行的回复仍存续时返回。

UDP 请求提供源地址、原始目的地址和触发请求的载荷。`Accept` 创建已连接的 `UDPConn`，尝试把首个数据报的副本放入新连接的接收队列，并保留完整四元组用于后续分发。连接绑定原始目的地址并连接到原始源地址。`Read` 只接收该对端的载荷，`Write` 向该对端回复，`WriteTo` 返回 `net.ErrWriteToConnected`。`Listen` 创建绑定到原始目的地址的未连接 `UDPConn`，`ReadFrom` 可接收来自所有后续源地址的载荷，`WriteTo` 可向其回复。两种操作都会尝试把首个数据报送入新套接字的有界接收队列。即使入队失败，端点也会保留注册。处理器必须等待 `Accept` 或 `Listen` 完成，所得连接在回调返回后仍然有效。两种创建方法均接受 `Dialer` 使用的 UDP/IP `SocketOption`，并在取得请求处置权之前验证选项。转发得到的监听器独占流的归属，因此拒绝绑定复用选项。`Reply` 向原方向的发送端写入一个数据报，不保留流状态，默认使用 `Flow().Destination` 作为源地址。`ReplyFrom` 可选择任意有效的同地址族源地址和 UDP 端口。源地址无需列在 `LocalAddresses` 中，单播、组播、广播均可作为源地址，源端口为零时会原样保留。无状态透明回复的目的地址始终为 `Flow().Source`。回复可以重复或重试，之后仍可调用 `Accept`、`Listen`、`Detach`、`DetachForReplies`、`Drop` 或 `Reject`。无状态回复使用当前 `Config.UDP` 的默认出站设置。

ICMP 请求同样提供经过校验和验证的完整报文。`Reply` 可重复向原发送端回复，并重新计算校验和。`IPPacket` 提供重组后的完整三层报文。请求中的数据为只读，且仅在回调期间有效。分离后的响应器则持有自己的可写快照。在两种形式中，`Message().Payload` 都直接引用 ICMP 区域。分离后的 `Source`、`Destination`、`Type` 和 `Code` 保留原始元数据。修改载荷中相应的字节会使 `IsEchoRequest` 返回 `false`，修改 IP 首部字节则不影响元数据归类。
`ICMPForwarderMessage.ICMPMessage` 验证当前报文的快照并返回零拷贝的结构化视图，其 `Body` 直接引用 `Payload[4:]`。`SetICMPMessage` 执行逆向转换，重新计算校验和，并尽量复用 `Payload` 的已有容量。验证失败时，转发器报文保持不变。

`ReplyIPPacket` 用于发送包含 IP 首部的 ICMP 回复。回复的目的地址必须等于触发请求的报文的源地址。回复可使用任意有效的同地址族源地址，无需检查它是否属于本协议栈，也不限制它的地址类别。协议栈复制调用者提供的数据，修正 IPv4 的 Total Length 或 IPv6 的 Payload Length，重新计算外层 IPv4 和 ICMP 校验和，并保留其他受支持的首部字段。若 IPv6 报文无需分片，已有的原子分片首部会原样保留，仅清零保留字段。需要分片时，会替换已有的原子分片首部，并将分片首部插在 RFC 8200 定义的逐分片首部链之后。IPv4 报文需要分片且设置了 DF 时返回 `syscall.EMSGSIZE`，否则执行源端分片，保留标记为复制的 IPv4 选项。根据 RFC 4443，超过 IPv6 最小 MTU（1280 字节）的 ICMPv6 差错报文会被拒绝，信息报文则允许分片。`IsEchoRequest` 识别 IPv4 或 IPv6 Echo Request，`ReplyEcho` 直接构造回复，保留标识符、序列号和数据。

IP 请求处理已通过验证并重组完成、未匹配 `IPConn` 的上层协议数据。TCP、UDP、ICMP 和 IPv6 No Next Header 不在此范围内。匹配的原始协议套接字始终拥有更高优先级。`Message` 提供源地址、目的地址、协议号、接收报文的跳数限制、流量类别、IPv6 流标签和协议载荷。`Reply` 使用相同协议号向原发送端回复，沿用当前 `Config.IP` 的默认出站设置。`Reject` 发送 IPv4 Protocol Unreachable 或 IPv6 Parameter Problem。No Next Header 只在 IPv6 中有特殊含义，IPv4 的协议号 59 按普通协议处理。

UDP、IP 和 ICMP 处理器在 `Stack.Write` 或回环报文交付期间同步运行。并发写入可能并发调用这些处理器。处理器应迅速返回，等待依赖同一次报文交付才能到达的流量会导致死锁。请求对象和请求方法返回的载荷均为借用数据，仅在回调期间有效。`Reply`、`ReplyFrom`、`ReplyIPPacket` 和 `ReplyEcho` 可以反复调用，请求仍可继续处理。处理器可以尝试回复零次或多次，并最多选择一次终结操作。若至少尝试回复一次并直接返回，请求正常结束。若既未尝试回复也未执行终结操作，返回时会隐式执行 `Drop`。所有请求方法的调用都必须在回调返回之前完成。

UDP 请求的终结操作包括 `Accept`、`Listen`、`Detach`、`DetachForReplies`、`Drop` 和 `Reject`，IP 和 ICMP 请求的终结操作包括 `Detach`、`DetachForReplies`、`Drop` 和 `Reject`。两个分离方法都会将请求从转发器的待处理集合中移除，并将异步回复的所有权移交给调用者持有的响应器。`Detach` 还会复制输入快照，并保留 `Reject` 所需引用的原始报文。若调用者只需回复，可以调用 `DetachForReplies` 省去这些复制。下图展示所有权和引用方向。

```text
Stack -> registered Forwarder -> pending callback-scoped Request
                                   |
                                   | Detach or DetachForReplies
                                   v
Caller -> detached Responder -> originating Forwarder state -> Stack
```

下方的引用链是单向的。响应器保留对原转发器状态和协议栈的访问权，以支持输出、诊断和 `Done` 通道，原转发器和协议栈均不持有响应器。响应器的生命周期不受回调或请求限制，仍受原转发器状态约束。调用者可以保留响应器、将其交给另一个 goroutine 或丢弃它。并发访问可写快照时，由调用者负责同步。请求的终结操作开始之前已发起的回复可以完成。之后发起的回复会返回 `ErrForwarderRequestCompleted`。重复执行终结操作或对已失效的请求执行终结操作也会返回同一错误。

分离后的 UDP、IP 或 ICMP 响应器在活动状态和仅回复状态下均支持重复或并发回复。参数、转发器、配置、路由、PMTU 或协议栈错误只影响当前调用。后续仍可尝试回复，活动状态下也可执行终结操作。本地输出队列压力按下文所述的尽力发送策略处理。并发调用没有执行顺序保证。

`RestrictToReplies` 将 `Detach` 返回的响应器不可逆地限制为 `DetachForReplies` 所提供的能力。它释放响应器对已复制输入数据的引用，无需执行 `Drop` 或 `Reject`，也不会增加相应操作的计数。UDP 响应器保留 `Flow`、`Reply`、`ReplyFrom` 和 `Done`。IP 响应器保留 `Message` 中的元数据、`Reply` 和 `Done`。ICMP 响应器保留 `Message` 中的元数据、`Reply`、`ReplyIPPacket` 和 `Done`。限制后，从快照读取载荷或报文会得到 `nil`。调用适用的 `ReplyEcho`、`Drop` 或 `Reject` 方法时返回 `net.ErrClosed`。重复调用 `RestrictToReplies` 是幂等的，在 `DetachForReplies` 返回的响应器上调用也不会产生额外效果。只有已终结的响应器会在调用 `RestrictToReplies` 时返回 `net.ErrClosed`。调用该方法时，响应器的其他方法均不得执行。该方法返回后可以继续并发回复。在限制之前取得的切片仍然有效，调用者保留切片期间，其底层存储始终有效。

无论响应器已经回复多少次，只要仍处于活动状态，就可以调用一次 `Drop` 或 `Reject` 来终结它。切换为仅回复状态后，这两个方法不可用。在活动响应器进入终结操作之前已经开始的回复可以完成，之后发起的回复或终结操作会返回 `net.ErrClosed`。终结操作可以在进行中的调用完成前返回。协议栈的集合、定时器和分离请求容量均不持有响应器，因此调用者可在最后一次回复后直接丢弃它，以释放自己的引用，无需执行终结操作，也不会影响终结操作的诊断计数。响应器的保留时间、并发上限、取消和超时均由调用者控制。每次输出都会重新检查转发器是否已关闭、当前目的地址策略是否允许发送，以及回程路由是否可用。关闭原转发器会关闭响应器的 `Done` 通道，随后的输出返回 `net.ErrClosed`。调用者持有的快照保持原有生命周期和内容。配置变化即时生效，各次调用分别报告相关错误。

请求上的 `Reply` 和所有 `Reject` 操作均不会等待出站队列。它们采用尽力发送策略。向外部链路发送时，如果队列压力过大，任何报文都可能被丢弃，包括源端分片序列中已经入队的分片，本次操作仍可成功返回。协议栈为未处理的本地流量自动生成的 TCP 复位报文和 ICMP 差错报文也采用这一策略。普通 UDP 和 IP 套接字采用下述有界入队策略。即使设备停止读取，它们的写入也不会等待队列容量。

`ForwarderInfo.Pending` 不统计调用者持有的响应器，也不统计已选定操作但仍在运行的处理器。`Accepted` 统计创建的 TCP/UDP 端点，`Replies` 统计完成的尽力回复调用，`ReplyErrors` 统计输出尝试失败的次数，包括参数和报文验证错误。请求或响应器已因终结操作完成时，随后的调用会因状态不符被拒绝，`ReplyErrors` 不计入这类调用。一个请求可以产生多次回复，因此回复计数可以超过 `Requests`。同一个请求也可以同时计入回复计数和一个终结操作计数。

只有转发得到的端点、请求上的回复或分离的响应器才能使用拦截到的目的地址作为出站源地址。关闭 `Promiscuous` 后，失去接收资格的目的地址所对应的转发连接会被关闭，待处理分片会被移除，仍处于回调范围内的请求会失效。此后响应器的输出也会因当前策略校验失败而被拒绝。关闭转发器会阻止新的兜底请求，使尚未选择操作的回调请求失效，且无需等待回调返回。请求或响应器已经取得执行权的输出仍可完成。已接收的 TCP 和 UDP 端点仍可继续使用，直至关闭或因配置变化失效。

主动套接字优先从 IANA 动态端口范围（`49152..65535`）分配端口。只有请求的绑定或 TCP 四元组在该范围内无法分配端口时，才会回退到非特权端口 `1024..49151`。低于 1024 的端口仅可显式绑定。
TCP 对本地和远端端点按 RFC 6056 的方式用 SipHash 生成偏移量，再以带密钥的全周期步长扫描端口。不同目的端点对应彼此分离的端口序列。在没有碰撞时，扫描完整个范围之前都不会重新分配刚刚关闭的四元组。密钥和初始游标在创建 `Stack` 时一次性从系统随机源读取。
应用可以用 `Config.MaxTCPConnections` 设置连接数上限，零值表示由可用资源决定连接数。监听器由应用显式创建，数量取决于可用内存。

当 `Config.Routes == nil` 时，栈为每个已配置的本地地址族安装一条默认路由。未配置地址的混杂模式栈则为两个地址族分别安装默认路由。传入非 nil 的空路由切片时，仅准入目标本身为本地地址的报文。仅启用 IPv4 的栈支持低至 68 字节的 MTU，配置了 IPv6 本地地址或出站路由的栈要求至少达到 IPv6 的最小 MTU，即 1280 字节。
`Config.AddressProperties` 提供 `netip.Prefix` 无法表达的已弃用和临时地址状态。自动选源按 RFC 6724 的顺序依次考虑地址相同、作用域、弃用状态、标签、临时地址和最长前缀。标签匹配后，`PreferTemporaryAddresses` 可优先选择 IPv6 临时隐私地址，零值优先选择稳定地址。每个属性键都必须对应已配置的本地地址，`Temporary` 仅适用于 IPv6。
`Config.TCP` 定义新建连接和监听器继承的策略，包括自动调整的接收和发送缓冲区的初始值和上限、已完成握手和半开连接的监听队列、拥塞控制、最大发送节奏速率、保活、接收空闲超时、Nagle 算法、TCP 用户超时、DSCP 位和 IPv6 流标签。TCP 流标签为零时，栈根据连接四元组和密钥选取稳定标签。非零值为新连接指定固定标签。最大发送节奏速率为零时不限速，非零值按字节每秒限制受节奏控制的数据发送速率。初始数据突发和控制报文可以超出该速率。
拥塞控制选择器接受已注册的字符串名称。内置名称由 `CongestionControlCUBIC`、`CongestionControlReno`、`CongestionControlBBR` 和 `CongestionControlBBR3` 提供，空名称选用 CUBIC。调用者也可以传入下文介绍的本地 `CongestionControlFactory`。
`UpdateConfig` 会对未显式覆盖拥塞控制策略的已建立连接应用新的控制器，现有套接字继续使用其余已经继承的策略。栈按每条连接的接收缓冲区上限选择接收窗口缩放因子，以保留小缓冲区的窗口精度，并让高带宽时延积连接用足自动配置的上限。调用 `SetReadBuffer` 或 `SetWriteBuffer` 后，相应方向的缓冲区固定为应用指定的大小并关闭自动增长，与操作系统 TCP 栈的用户锁定行为一致。为兑现已经通告的缩放接收窗口，栈可以暂时多接收至多一个缩放单位的字节，额外字节属于协议承诺。缓冲区根据每个 RTT 内应用已读取及对端已确认的字节数自动增长，避免短 RTT 下因调度产生的批处理放大缓冲区。
`SetCongestionControl`、`SetCongestionControlFactory`、`SetMaximumPacingRate` 和 `SetTrafficClass` 可覆盖单条连接的设置。显式选定的拥塞控制名称或本地工厂优先于后续通过 `UpdateConfig` 设置的默认值。向 `SetMaximumPacingRate` 传入零会解除限速，并保留控制器的路径模型。BBR 以 Linux 风格的发送量子成组调度，分摊用户态 actor 的调度开销。每组至多四个完整发送量子，发送节奏时钟到期前最多可预支一组。

`Config.UDP` 和 `Config.IP` 定义新数据报套接字继承的接收缓冲区容量、路径 MTU 策略、默认 TTL 或跳数限制、默认 TOS 或流量类别，以及 IPv6 流标签策略。`Config.IP` 还决定新建 IP 协议套接字的读写是否包含完整 IP 报文。`SetReadBuffer`、`SetPathMTUDiscovery`、`SetHopLimit`、`SetTrafficClass` 和 `SetFlowLabel` 可覆盖单个套接字的设置。配置中的流标签为零时，每个流都根据密钥选取稳定标签。显式将套接字的流标签设为零会关闭自动标记。非零的消息控制字段覆盖套接字默认值。原始 OOB 数据中的 TOS、流量类别或流标签若明确编码为零，仍可与省略该字段区分。

`PathMTUDiscovery` 使用 Linux 的 `IP_PMTUDISC_*` 数值。`Dont` 使用已确认的目的路径 MTU，允许源端分片，并清除 IPv4 DF 位。`Want` 同样使用目的路径 MTU，对大小合适的 IPv4 报文请求设置 DF，必要时仍可在本地分片。`Do` 使用目的路径 MTU，并在需要分片时返回 `EMSGSIZE`。`Probe` 使用链路 MTU，忽略目的路径 MTU，请求设置 DF，超出链路 MTU 时返回 `EMSGSIZE`。`Interface` 使用链路 MTU，清除 DF，并拒绝过大的本地报文。`Omit` 允许这类报文在源端分片。`Interface` 和 `Omit` 均忽略相应套接字收到的 ICMP 路径 MTU 更新，与 Linux 一致。零值对应 `Dont`，因此 MIPS 默认允许数据报分片。

套接字操作失败时使用 `*net.OpError`，可以通过 `errors.Is` 匹配 `os.ErrDeadlineExceeded`、`net.ErrClosed` 和系统调用错误。
TCP 的有序关闭直接返回 `io.EOF`。尝试在已连接的 UDP 或 IP 套接字上向显式指定的目的地址写入时，仍会得到 `net.ErrWriteToConnected`。
通过校验的异步 ICMP 错误也可以匹配对应的系统调用错误，并可通过 `errors.As` 取得 `mipstack.ICMPError` 以检查详情。

`TCPConn.CloseRead` 关闭应用的接收方向，丢弃已缓冲的接收数据并唤醒等待数据的读取操作，同时保持 TCP 连接状态。
`TCPConn.CloseWrite` 关闭发送方向，唤醒等待发送缓冲区腾出空间的写入操作，并在已接收的待发送字节之后排入 FIN。
这两个方法保留相反方向，立即返回。正在阻塞的外部 `ReadFrom` 数据源或 `WriteTo` 目标需要自行结束相应操作。
`TCPConn.SetLinger` 支持后台正常关闭、强制关闭和限时等待确认。`UDPConn.SetReadBuffer` 调整接收队列占用内存的大致上限，载荷、每个数据报的元数据和排队的异步错误共用这一上限。`IPConn` 采用相同策略。
`SetReceiveErrors(true)` 保留可上报的异步 ICMP 错误，由非阻塞的 `ReadError` 读取。错误队列为空时返回 `EAGAIN`。常规读取、UDP 写入和带 IP 首部的 IP 写入也会报告待处理错误，并保留队列中供 `ReadError` 读取的条目。仅含协议载荷的 IP 写入跳过这种错误报告。
默认情况下，未连接的套接字省略异步 ICMP 错误报告，相关的路径 MTU 更新仍会生效。已连接的套接字优先于排队的载荷返回硬错误。关闭该选项时会清空 `ReadError` 条目并保留常规待处理错误。`ReceiveErrors` 返回当前模式。
UDP 和 IP 写入立即在有限容量内尝试入队一次。已入队的报文可能因按流替换而被淘汰。单播输出或发往外部链路的非单播副本无法入队时，启用错误报告的写入返回 `ENOBUFS`，默认模式下返回写入成功。报文入队后的淘汰不在报告范围内。
接收侧的组播和广播回环副本仍以尽力而为的方式交付。UDP 和 IP 没有独立的套接字发送队列，`SetWriteBuffer` 仅校验参数，写入截止时间只在尝试入队前检查一次。

UDP 和 IP 的 `ReadBatch` 和 `WriteBatch` 也接受与 Linux 兼容的消息标志。
`MessageFlagPeek` 保留已排队的载荷，但遇到批量读取的首条常规消息是待处理套接字错误时，会消费该错误。与 Linux 一样，成功的 `MessageFlagErrorQueue` 读取会移除所读取的条目，并可能从下一条重新设置常规待处理错误。错误队列读取始终为非阻塞，并返回失败报文中被引用的载荷、`Addr` 中的原始目的地址以及 `OOB` 中的 Linux `sock_extended_err` 记录。
`MessageFlagDontWait` 使批量读取的第一次读取采用非阻塞模式。写入本身无需阻塞等待设备容量，因此可以接受该标志，入队规则保持一致。
`MessageFlagTruncated` 请求常规数据报的完整载荷长度。读取错误队列时始终报告实际复制的载荷长度，该标志仅表示队列中的引用数据更长。此标志和 `MessageFlagControlTruncated` 都可作为截断结果返回。源端分片后发往外部的报文按传输顺序逐片尝试入队。过载时按流调度可像普通链路丢包一样淘汰已入队的分片，后续分片入队失败时，已入队且未被淘汰的分片仍可发送。本地回环要求分片全部入队，避免重组器收到因容量不足而缺少分片的数据报。

`SocketErrorControlMessage.Parse` 从可包含多条记录的 OOB 缓冲区中查找一条 Linux `sock_extended_err` 记录。`MarshalBinary` 和 `AppendBinary` 可将结构化值编码为一条规范、完整且对齐的记录。目标缓冲区容量充足时，`AppendBinary` 可以将记录追加到其他辅助数据中，无需分配内存。错误来源地址决定使用 `IP_RECVERR` 还是 `IPV6_RECVERR`。IPv4 映射地址沿用 IPv6 sockaddr 表示形式，与 Linux IPv6 套接字错误队列一致。
编码时，`SocketErrorControlMessage` 未表示的字段一律置零，包括保留字节以及 sockaddr 的端口、流信息和作用域字段。错误来源地址必须有效且不带区域标识。`Parse` 拒绝 Linux 的 `AF_UNSPEC` 错误来源，因为该结构没有独立字段保留控制消息的地址族，无法在重新编码时明确还原。

普通 `IPConn` 收发上层协议载荷。启用 `IPHeaderIncludedOnWrite` 后，IPv4 写入遵循 Linux `IP_HDRINCL` 行为。栈会补齐零值的源地址和标识字段、修正总长度和首部校验和，并保留调用者提供的其余首部和载荷。IPv6 写入与 Linux `IPV6_HDRINCL` 一样，逐字节保留传入的报文。路由选择使用目的地址参数，独立于两种 IP 首部中携带的目的地址。`IPHeaderIncludedOnRead` 返回校验并重组后的完整报文，保留 IPv4 选项和 IPv6 扩展首部，并清除分片状态。调用者的写入缓冲区以及排入各个原始套接字的报文分别拥有独立的存储。

`TCPConn.Info` 从连接 actor 取得一致的实时诊断快照，并在连接关闭后保留最后一份快照。信息包括 RFC 9293 定义的连接状态、本地和远端端点、协商的扩展、RTT 和 RTO、拥塞控制器、cwnd 和 ssthresh、对端窗口和接收窗口、在途字节数、BBR 的交付速率与发送节奏速率及模式、路径 MTU 和主动探测状态、缓冲区占用和自动调整上限、字节计数器、恢复状态、继承的保活、Nagle、DSCP 和流标签策略、窗口缩放因子，以及该连接的重传、路径 MTU 探测和误判恢复计数器。
快照区分应用受限和主机调度受限的交付情况，并记录显著的发送唤醒延迟，便于区分本地运行时停顿和路径带宽下降。快照会同时报告已配置的最大发送节奏速率和实际生效的速率。
它还报告按字节限制容量的 actor 队列的当前和峰值占用以及队列丢弃次数，便于区分调度器或接入链路的反压与网络丢包。
`TCPListener.Info` 报告接收队列与 SYN 队列的当前占用、容量、生命周期峰值，以及握手、SYN cookie、接受连接、超时和队列丢弃计数器。`UDPConn.Info` 和 `IPConn.Info` 报告端点标识、队列占用、套接字默认值、已连接套接字的路径 MTU，以及累计接收、接收丢弃和成功写入次数。
写入计数包括因默认策略而未报告本地入队失败的写入。报文入队后因链路调度被丢弃时，累计写入计数也不会回退。
两者还报告路径 MTU 发现模式、显式错误模式、队列中的错误数量和字节数，以及因共享接收缓冲区达到上限而丢弃的错误数。ICMP 错误报告生效时，打开的套接字保留最近一条可关联的错误。关闭套接字会释放该诊断状态并保留累计计数器。
如果 `IPConn` 自动选择流标签，则报告为零，因为原始载荷字段可能在每次写入时选出不同的流。固定流标签按实际配置报告。

UDP 消息方法在所有平台上统一使用 Linux 64 位小端控制消息布局。`ReadMsgUDP` 为报文目的地址生成 `IP_PKTINFO` 或 `IPV6_PKTINFO`，并提供 TTL 或跳数限制、TOS 或流量类别，以及 Linux 的 `MSG_TRUNC` 或 `MSG_CTRUNC` 标志。将这些控制数据传给 `WriteMsgUDP` 可选择相应的栈管理源地址和输出首部字段。IPv6 消息还携带 Linux 的 `IPV6_FLOWINFO`。写入时遵循 RFC 3542，将低 20 位流标签和报文中的流量类别独立处理。报文流量类别独立取自 `IPV6_TCLASS` 或套接字默认值，`IPV6_FLOWINFO` 无法覆盖它。
`IPConn` 使用相同的辅助数据表示。辅助数据的剩余字节不足以容纳完整控制首部时，解析按 Linux 的行为停止，这也适用于跳过对齐填充之后剩余字节不足的情况。完整记录的长度和载荷仍须通过校验。

`IPv4ControlMessage` 和 `IPv6ControlMessage` 提供辅助数据的结构化表示。`Parse` 解码读取消息返回的 OOB 数据，`Marshal` 为消息写入编码 `Src`、TTL 或跳数限制以及 TOS 或流量类别。`IPv6ControlMessage` 还提供 20 位流标签。跳数限制或流量类别为 `-1` 时，使用 RFC 3542 中要求采用内核默认值的特殊值。解析时填充 `Dst`。MIPS 只有一条接入链路，`IfIndex` 始终为零。对于 IPv4，`IPv4ControlMessage.Parse` 从 IP 首部的目的地址（`ipi_addr`）取出 `Dst`，`Marshal` 则使用 `Src`（`ipi_spec_dst`）选择源地址。

`UDPConn.ReadBatch`、`WriteBatch` 以及 `IPConn.ReadBatch`、`WriteBatch` 采用与 `x/net/ipv4` 和 `x/net/ipv6` 相同的 `SocketMessage` 布局。`Buffers` 包含分散读写的载荷，`OOB` 包含辅助数据，`Addr` 保存对端地址，`N`、`NN` 和 `Flags` 保存操作结果。批量读取会等待首条消息，随后只读取当前可用的连续消息。`MessageFlagDontWait` 使首次读取采用非阻塞模式。
`MessageFlagTruncated` 和 `MessageFlagControlTruncated` 对应所有平台上固定返回的 Linux 结果标志。批量操作遵循 Linux `recvmmsg` 和 `sendmmsg` 的成功前缀语义。成功处理一条或多条消息后遇到待处理的套接字错误时，本次返回已完成的前缀，将错误留给下一次套接字操作。未处理的消息及其结果字段保持原值。
批量写入接受 `MessageFlagDontWait`，遇到其他非零写入标志时返回 `EOPNOTSUPP`。

## 协议行为

TCP 支持主动和被动打开、容量受限的 accept 队列和 SYN 队列、按四元组并发分流，以及对不同对端元组安全地复用本地端口。TCP 按照 Linux 的方式，对符合条件的被动连接 TIME_WAIT 元组执行 RFC 6191 序列号和时间戳准入检查，再予以复用。活跃连接和 TIME_WAIT 状态均有资源上限。

通过验证的入站报文段在动态分配、按字节数限制容量的 FIFO 队列中等待处理。空闲连接省去大型 channel 的开销，高吞吐连接则可以充分利用字节额度，无须受固定报文段数约束。初始序列号遵循 RFC 6528，将每 4 微秒递增的单调计数器与四元组偏移量相加。偏移量使用各协议栈实例独有的 128 位密钥，通过 SipHash 计算。数据路径包括有容量上限的收发缓冲区、带指数退避的自适应 RTO、可选的 CUBIC、Reno、BBRv1 和 BBRv3 拥塞控制、窗口缩放、延迟 ACK、结合比例速率降低（PRR）的 SACK 多缺口恢复、基于时间的 RACK 丢包检测、尾部丢包探测、带 PAWS 的时间戳协商以及经典 ECN 反馈。接收方的确认策略学习对端的实际报文段大小，避免把长度可变的 SACK 选项或应用产生的尾段误判为 MSS 变小。未确认数据超过学得的一个报文段大小后发送 ACK。在启动、空闲后重启、乱序、丢包和 ECN 反馈时使用有上限的快速 ACK 额度。对于能够及时应答的请求与响应流量，优先捎带确认。有状态的 SYN 或 SYN-ACK 携带的数据和 FIN 会保留到握手结束，连接进入 ESTABLISHED 后才处理。SYN cookie 模式保持无状态，SYN 中未经确认的数据仅在对端随最终 ACK 或在其后重传时才被接收。

TCP 负责收集丢包证据、选择 SACK、RACK 或 TLP 重传、提供 PRR 输入，并采集通用交付速率样本。Reno、CUBIC、BBRv1 和 BBRv3 均通过公开的 `CongestionController` 事件接口接入，每条连接拥有独立的控制器及其窗口策略和私有模型。因此，新增控制器无需改动 TCP actor 的协议分支。依赖交付速率的控制器可以复用通用采样器，避免重复实现 TCP 序列号与 SACK 记分板逻辑。

自定义算法可以通过 `RegisterCongestionControl` 在进程范围内注册，并通过 `TCPSocketDefaults.CongestionControl` 按名称选择。注册永久有效，同名注册不会替换现有项，因此活跃连接引用的工厂始终有效。程序也可以通过 `NewCongestionControlFactory`，使用具名的 `CongestionControlDefinition` 构造不可变的本地 `CongestionControlFactory`，将其设为 `TCPSocketDefaults.CongestionControlFactory`，或使用 `SetCongestionControlFactory` 为一条活跃连接选择该工厂。只有显式调用 `RegisterCongestionControl` 才会将本地工厂加入进程注册表。各本地工厂可以共用诊断名称而采用不同配置，活跃连接在应用配置更新时按指针比较工厂。构造函数会复制并私有保存定义，调用者此后修改自己的值不会改变工厂。`TCPSocketDefaults` 的名称字段和工厂字段互斥。

每次调用工厂都按值传入 `CongestionControlContext`，包含本地与远端端点，以及连接的主动、被动或转发角色。工厂只能读取这份不可变的连接身份快照，因此不会经 `TCPConn` 重入并使连接 actor 死锁。动态的 MSS、RTT、窗口、发送节奏（pacing）、交付、丢包和恢复状态通过事件传递。工厂可以捕获共享的只读配置，每条连接须创建独立的控制器。不同连接的工厂调用和控制器实例可能并发运行。

控制器首先收到 `CongestionEventInitialize`。后续回调在所属连接的 actor 上串行执行，复用 `CongestionEvent` 的存储。回调须及时返回，且事件仅在回调期间有效。更换控制器或连接 actor 退出前，最后一次回调为用于观察的 `CongestionEventRelease`。控制器可在其中清理自己拥有的资源，须及时返回，并在返回前结束由此回调启动的工作。实现须忽略未知事件类型，以便新版本协议栈在保持单方法接口不变的情况下增加可观察信息。更换现有控制器时，初始化事件包含当前传输层恢复阶段，连接仍处于原阶段。

`CongestionState` 提供与 Linux 对应的连接视图。控制器可在允许输出相应值的事件中直接修改 cwnd 和 ssthresh。控制器也可为通用节奏控制器指定明确的字节速率，或声明 `CongestionControlFeatureCustomPacing`，自行管理发送时限与唤醒计量。声明 `CongestionControlFeatureDeliveryRate` 后，协议栈为每次发送保留元数据，并在 ACK 事件中提供与 Linux 对应的速率样本。仅启用该特性的算法承担采样开销。样本通过访问器提供只读视图，在本次回调内有效，采样器内部实现可独立演进。

`CongestionControlFeatureTransmissionEvents` 启用初次发送与重传回调，自定义发送节奏必须启用此特性。控制器可以为每次发送代次关联一个 64 位 `PacketState` 值。TCP 在选中的交付速率样本中原样返回该值。`CongestionRateSample.PacketLossEvidenceValid` 表示能否使用所选发送代次进行丢包归因。已被 SACK 覆盖的发送代次保留其 `PacketState`，但此方法返回 false。返回 true 仅表明不存在这一种 SACK 歧义。调用者仍须分别检查 `PacketState` 是否存在、`Valid()` 是否为 true、发送事件是否启用，以及重传归因的其他歧义。

`CongestionControlFeatureLossEvents` 还会保留该值至对应发送代次被证实丢失，并按发送代次报告 SACK、RACK、RTO 和尾部丢包探测恢复事件。丢包事件中的 `CongestionEvent.PacketLossEvidenceValid` 指示所保存的 `PacketState` 能否用于归因。对端撤回 SACK 确认引发的恢复无法将丢包归因至旧发送代次，交付速率控制器也无法使用已由 SACK 消费的快照。`CongestionRateSample.TailLossProbeACK` 标识恰好覆盖 TLP 重传范围的 ACK。此类 ACK 按 Linux 的做法视为有歧义，模型可保留交付信号，等待后续 ACK 或 DSACK 证据判定丢包。

`CongestionControlFeatureCustomRecovery` 允许控制器参与 PRR、恢复窗口以及撤销误判恢复时的窗口决策。未启用时，TCP 按 RFC 的默认策略处理这些阶段，无须派发细分事件。所有控制器都能接收检查点与撤销通知，以便在误判恢复后还原私有状态。`CongestionControlFeatureCustomWindowValidation` 由处理发送事件的控制器自行校验空闲和应用受限时的 cwnd，供基于模型的算法使用。

针对 `SND.UNA` 且通过验证的网络不可达或主机不可达反馈，会按照 RFC 6069 TCP-LD 回退一级 RTO 退避。已建立连接仍将此类网络错误视为软错误。协商了 SACK 的连接只将新报告的记分板信息计入 RFC 6675 的 `DupAcks`。重复的累计 ACK 和未提供新 SACK 数据的窗口探测响应无法触发丢包恢复。通过校验的乱序 ACK 可以刷新 TS.Recent 并报告 SACK 或 DSACK，同时保持发送窗口和累计 ACK 的 RTO 计时。接收端先及时发送三个重复 ACK，再执行与 Linux 相似且有上限的 SACK 压缩。发送端在察觉对端可能撤回 SACK 确认时会稍作等待，再清除相互矛盾的记分板状态并进入超时恢复。

Reno 和 CUBIC 在初始慢启动阶段使用 RFC 9406 HyStart++ 和保守慢启动，BBR 使用自己的 Startup 模型。Eifel 时间戳与保守的 DSACK 计量用于检测误触发的快速重传和超时。RFC 5682 的 F-RTO 可独立于这两种机制检测误判超时。一旦检测到误判超时，RFC 4015 恢复策略会限制还原后的拥塞窗口并采用更保守的 RTO。Reno 和 CUBIC 还按照 Linux 的做法执行 RFC 2861 空闲和应用受限场景的拥塞窗口校验，基于模型的控制器保留自己的窗口策略。TCP 也处理能识别重叠的接收重组、携带数据的零窗口探测、RFC 5961 复位校验、截止时间、半关闭、FIN 所涉及的连接状态以及 TIME_WAIT。复位校验对已消费 FIN 和接收端 SACK 边界的处理与 Linux 兼容。

BBR 按字节计量，实现 Linux BBRv1。每个初次发送或重传的序列范围都附带一份与 Linux 对应的交付快照。处理 ACK 时，速率采样取发送阶段和确认阶段中较长的时长，并使用保留三个候选值的十轮滑动最大值以及十秒最小 RTT 滤波。Startup、Drain、ProbeBW 和 ProbeRTT 各阶段使用 Linux 定点增益，支持随机化 ProbeBW 阶段、ACK 聚合补偿、令牌桶限流检测、空闲后重启以及首轮报文守恒。SACK 和 RACK 负责证实丢包并选择重传。按发送代次计量时，仅在替代代次被独立证实丢失后，推测性重传才纳入 BBR 丢包模型。单独失败的 PLPMTU 探测也不计入该模型。

BBR 自行控制发送节奏和 cwnd，并复用通用恢复机制。Go 连接 actor 不具备内核的 fq 节奏控制。若一次发送唤醒显著晚于预期，会将样本标记为受本地调度限制，避免将调度延迟误判为路径带宽下降。完整的调度受限轮次仍参与 Startup 带宽平台判定，避免持续的宿主负载使连接停留在该阶段。节奏控制最多保留一个发送量子的逾期额度，每轮 actor 最多合并四个完整量子，且最多提前计入一个受限批次的额度，防止追赶发送进度时产生无界突发。

BBR3 按字节计量，独立实现 Google 公开的 Linux BBRv3 模型。它保留 STARTUP、DRAIN、PROBE_BW 和 PROBE_RTT。PROBE_BW 使用 DOWN、CRUISE、REFILL 和 UP 阶段及相应的 ACK 反馈状态机。路径模型包括在两个周期上取最大值的 `bw_hi`、短期 `bw_lo` 和 `inflight_lo` 界限，以及稳健的 `inflight_hi` 界限。模型还支持按发送代次重建丢包前缀、根据丢包退出 STARTUP、与 Reno 共存的探测间隔、按实际时间随机化的探测间隔和 ACK 聚合。PROBE_RTT 有独立的五秒触发条件，全局最小 RTT 窗口为十秒。撤销恢复时，还原恢复前约束较宽的模型界限。

经典 RFC 3168 ECE 无法提供 Linux BBRv3 低时延 ECN 模型所需的精确同质 CE 计数和路由级低时延 ECN 资格信息。MIPS 使用普通 TCP 拥塞恢复路径处理经典 ECN，未启用 BBRv3 的低时延 ECN 模型。单链路的端点协议栈没有内核路由重新散列操作，因而未实现保护性负载均衡（PLB）。连接 actor 按 TCP 段维护状态，并将其组织成有上限的节奏发送批次。发送时在途与丢包快照，以及模型可见的全部发送时限，仍按连接维护。TUN 适配器合并的是已经出队且具备发送资格的报文。

RTT 以报文到达时间为采样依据。最小 RTT 使用与 Linux 相同的三样本滑动最小值，窗口为 300 秒，以便路由变化后替换过时的路径记录，同时限制样本数。当接收任务与协议定时器同时就绪时，actor 先处理当时已入队的有限接收快照，随后处理定时器。本轮中新到的报文留到下一轮，避免宿主调度延迟造成虚假丢包判定，也保证持续收包时重传、存活检测、发送节奏和 PMTU 定时器仍能得到处理。报文进入接入设备队列时记录发送时间。只要原始报文仍占用出站队列，相关丢包定时器就推迟处理，避免把链路背压误判为网络丢包。

TCP 用户超时遵循 Linux 的 `TCP_USER_TIMEOUT`。它只用于已同步的连接状态，限制数据保持未确认或因零窗口而无法发送的时间，超时返回 `ETIMEDOUT`。重传和保活探测仍按各自的定时策略运行。重传不会重置绝对截止时间，修改用户超时也不会重启已经开始的零窗口阻塞过程。在没有未确认数据或 FIN 时，连续未获应答的零窗口探测有有限的重试额度。对尚未关闭的连接，最后一次探测的应答等待期从观察到探测报文离开设备出站队列时开始。已发出的数据或 FIN 仍使用普通重传定时器。只要持续收到有效的当前 ACK，尚未关闭的连接即使窗口持续为零也保持存活。没有配置用户超时时，持续无响应的时间上限为最大重传超时的两倍。完整的 `Close` 在上述两种情况下都维持有限的重试额度。

被接受的旧 ACK 仍可携带有效数据和选择性确认，尚未获应答的保活探测计数及 ECN CWR 反馈状态则保持原样。收到新数据会推迟空闲和保活检查，即使该数据附带的是旧 ACK。修改套接字选项会保留无应答的保活探测计数。重新启用保活会开始新的空闲等待期，并保留原探测次数。启用保活时，用户超时取代按探测次数关闭的策略。至少发过一次探测且下一次保活检查到期后，协议栈会在发送下一次探测前检查用户超时。MIPS 将用户超时作为本地套接字策略，省略可选的 RFC 5482 UTO 通告。

SYN 积压队列或配置的连接容量耗尽时，被动打开切换到无状态 SYN cookie，避免继续保留半开连接。各协议栈实例使用自己的随机密钥，对完整四元组、客户端序列号、近期时间段和协商选项进行认证。有效的最终 ACK 可还原保守的 MSS 及通过认证的协商选项。若 SYN 缺少时间戳选项，携带 cookie 的 SYN-ACK 省略 SACK 和窗口缩放协商。若该 ACK 缺少时间戳，还原后的连接禁用时间戳、SACK、窗口缩放和 ECN。为兼容无状态 cookie，协议栈接受带时间戳且 TSecr 为零的 ACK。RFC 7323 的这个无符号字段本身无法区分零值回显和被剥除的回显。对于已经协商的 SACK、窗口缩放和 ECN，cookie 通过认证后仍会恢复这些选项。此做法比 Linux 对零回显的保守回退策略更宽松。只有通过认证且仍然有效的 cookie 才会分配连接。

通过验证的 ICMP Packet Too Big 错误用于维护有容量上限和有效期的目的地 PMTU 缓存。只有错误类型与代码的组合及所引用的 TCP 序列号范围通过检查，才能影响传输状态。`Stack.PathMTU` 返回当前已确认的值。对于自行管理探测的协议，`Stack.ConfirmPathMTU` 记录由应用确认的分组层回执。TCP 立即对未确认的数据重新分段，在缓存的 PMTU 降低值过期后，按 RFC 4821 使用二分查找进行 PLPMTUD。用于探测更大 PMTU 的报文携带真实数据，以累计 ACK 确认成功。只有经 SACK 证实的孤立丢包才会抑制拥塞响应。并发发生的其他丢包和超时按常规拥塞处理，并使用与 TCP 拥塞公平性兼容的探测退避。MSS 改变时保留拥塞控制所需的字节与报文计量关系。成功的探测还会更新同一目的路径上的其他流。路径出现故障时，可根据通过验证的 ICMP 降低 PMTU，或在多次发生 RTO 后，依据 IPv4 或 IPv6 PMTU 黑洞推断结果降低 PMTU。

UDP 在常规分片中使用已知的 MTU。`WritePathMTUProbe` 和 `WritePathMTUProbeTo` 发送明确禁止分片的探测报文。探测报文可以超过当前已确认的 PMTU，但不得超过第一跳 MTU。UDP 没有通用确认机制，应用须依照 RFC 8899 的分组层约定，使用自己的受保护确认机制，在确认收到探测报文后调用 `ConfirmPathMTU` 或 `ConfirmPathMTUFor`。发送探测报文本身不足以提高 PMTU。已连接的 UDP 套接字选择稳定的本地地址，并按远端元组过滤入站报文。未连接的套接字可向同一 IP 地址族内的任意目的地发送。两者都会将异步 ICMP 错误与最近使用过的远端端点关联。

`IPConn` 对协议载荷的写操作应用相同的近期目的地关联规则。当套接字的发现策略允许时，成功关联的 Packet Too Big 错误会更新共享的目的地 PMTU。其显式探测与确认方法遵循和 UDP 一样的应用层确认约定。

协议栈内部处理 ICMP 回显、不可达和 Packet Too Big、IPv4 分片、IPv6 源端分片，以及资源受限的 IPv4 和 IPv6 重组。分片重叠时丢弃整个数据报。未完成重组的数据报受数量、字节数、分片数和存活时间限制。非请求的复位响应、端口不可达响应及回显答复均受速率限制，RFC 5961 质询 ACK 也一样。ICMPv6 错误消息最长为 IPv6 最小 MTU。遇到生效且不支持的路由扩展首部时，按要求回复 Parameter Problem。

协议栈将重组后载荷的副本交给原始协议套接字，然后才运行内置的 TCP、UDP 或 ICMP 处理程序。多个匹配的套接字各自收到独立的副本。如果有监听者接收本来未知的协议，协议栈就抑制 Protocol Unreachable，无论该监听套接字的接收队列是否有容量接受匹配的流量。`ICMPv4Filter` 遵循 Linux 的 32 位 `ICMP_FILTER` 接收掩码。`ICMPv6Filter` 覆盖 RFC 3542 定义的全部 256 个类型。两者均可在创建时设置，也可在 `IPConn` 上原子替换，已入队的报文保持原处理结果。默认会验证接收的 ICMPv6 校验和，并为普通的载荷写入填充校验和。其他原始 IPv6 协议可以通过 `IPv6Checksum` 启用 RFC 3542 校验和的填充与验证，指定偶数的载荷偏移量。校验和处理发生在源端分片之前和重组之后，调用者提供的含首部写入数据保持原样。

`Stack.Stats` 返回无锁统计快照，包含活跃套接字数、分别统计的外部链路和回环报文准入与队列丢包、分类统计的 IP/TCP 报文和 actor 队列丢包、被动握手、SYN cookie 与 accept 队列结果、重传方式、PMTU 变化、分片清理和限速。`OutboundQueueDrops` 包括入队被拒和替换淘汰，`LoopbackQueueDrops` 统计回环入队被拒。二者的统计范围截至 `Stack.Read` 返回报文。

可选接口由常规 Go 链接器的可达性分析裁剪，无须构建标签。对于只主动连接 TCP 和监听 UDP 的调用者，链接器可移除 TCP 监听与 SYN cookie 代码、`ReusePort` 注册表、原始 `IPConn` 支持、消息控制辅助函数、转发器实现以及其他未引用的公开方法。这些 API 无需通过包级注册表或反射成为可达代码。

## 测试

在 xtun 仓库中运行协议测试和 TUN 集成测试。

```sh
go test ./internal/mipstack ./internal/inbound/tun
go test -tags with_low_memory ./internal/mipstack ./internal/inbound/tun
```

## 适用范围

MIPS 面向网络端点。`IPConn` 的原始套接字支持协议载荷和完整 IP 报文两种表示方式，避免依赖操作系统文件描述符。转发、NAT、组播路由、TCP 紧急数据和下一跳路由均超出实现范围。`LocalAddresses` 决定本地地址归属及源地址选择。`Routes` 提供目的地址准入、最长前缀匹配、路由度量值和可选的首选源地址。下层链路负责网关、下一跳和 L2 邻居处理。需要通用主机网络功能的应用应使用成熟的通用用户态协议栈。

现有实现也不包含 TCP Fast Open。完整的服务端实现必须在握手完成前交付 SYN 数据，并统筹 Fast Open cookie、SYN cookie、重传和 accept 的状态归属。仅解析选项或把数据延迟到 `Accept` 交付，均不符合 RFC 7413。当前 `DialTCP` API 未提供早期数据参数，因此现有调用者无法利用局部的客户端实现。

## 低内存构建

使用 `-tags with_low_memory` 构建可减少空闲 TCP 连接保留的缓冲区。初始发送块最小为 1 KiB，已确认发送块的最大可复用大小为 16 KiB，读完的数据块回收槽位保留 32 个。备用块过小时，会分配尺寸合适的首块。每个 UDP 套接字的默认接收队列容量从 4 MiB 降至 256 KiB。常规构建沿用现有默认值。显式设置的 `Config` 和单个套接字的缓冲区设置依然优先。

TCP 接收载荷缓存按协议栈实例计算，常规构建最多保留 512 个常见 MTU 缓冲区，低内存构建最多保留 64 个。`TCPConn.ReadFrom` 的进程级缓存复用已被累计确认的 32 KiB 发送块，常规构建上限为 512 KiB，低内存构建为 128 KiB。这两类缓存均按需填充。
