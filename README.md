# xtun

xtun 是一个 Linux 直连代理。它可以通过 TC eBPF 和 TUN 透明接收 TCP、UDP 流量，也可以在同一个 Mixed 端口接收 HTTP 和 SOCKS 请求。两种入口同时启动，共用连接管理、流量统计和内嵌 WebUI。

**所有出站都从本机直连目标。** 透明请求和显式代理请求可能显示相同的公网 IP。要确认请求走了哪条路径，请查看 WebUI 中的入口和会话日志。

[快速开始](#快速开始) · [验证两种入口](#验证两种入口) · [启动参数](#启动参数) · [连接管理与日志](#连接管理与日志) · [流量路径](#流量路径) · [故障排查](#故障排查)

## 快速开始

在 Linux 上构建。准备 Go（[go.mod](go.mod) 当前要求 1.27.4）、Make、支持 BPF 的 Clang/LLVM、Linux UAPI 和 libbpf 头文件。构建时会生成 eBPF 绑定，程序已内嵌对应架构的 eBPF 对象和 WebUI 静态资源。

```sh
make build
./bin/xtun -h
```

运行环境需要可用的 `/dev/net/tun`、主路由表中的默认路由，以及配置网卡、挂载 TC eBPF 和设置 `SO_MARK` 的权限。首次运行建议使用隔离网络或本地终端，挂载 TC 可能影响已有连接。

```sh
sudo ./bin/xtun -listen 127.0.0.1:7890
```

- 示例将 Mixed 绑定到 IPv4 回环地址。省略 `-listen` 时默认监听 `:7890`，**Mixed 不验证客户端身份**。
- 看到 `network configuration synced` 后，打开 [本机控制台](http://127.0.0.1:9090/)。仅看到 `mixed listener started` 或 `webui started` 时，TC 可能还在初始化。
- 使用 Ctrl+C 或 SIGTERM 停止。正常退出时 xtun 按程序 ID 移除自己的过滤器，并清理本实例创建且已空闲的 `clsact` 队列。

## 验证两种入口

保持 xtun 运行，在另一个终端执行。示例会访问外部服务 `ip-api.com`，也可以换成自己控制的公网 HTTP 地址。

```sh
url=http://ip-api.com/json

# 忽略环境变量中的代理设置，让请求按系统路由发出
curl --max-time 15 --noproxy '*' "$url"

# 显式指定 Mixed，并忽略环境变量中的 NO_PROXY
curl --max-time 15 --noproxy '' -x http://127.0.0.1:7890 "$url"
curl --max-time 15 --noproxy '' -x socks4a://127.0.0.1:7890 "$url"
curl --max-time 15 --noproxy '' -x socks5://127.0.0.1:7890 "$url"
curl --max-time 15 --noproxy '' -x socks5h://127.0.0.1:7890 "$url"
```

在 **连接管理** 中勾选 **保留已关闭**，短连接结束后也能查看。透明请求通常显示目标 IP，按域名搜索可能找不到它。

| 请求 | 预期入口 | 确认路径的日志 |
| --- | --- | --- |
| 普通 curl，目标经过已挂载的网卡且符合重定向条件 | TUN | `tun session requested`，其中 `destination` 为原始目标地址 |
| HTTP、SOCKS4a、SOCKS5 或 SOCKS5h | Mixed | `mixed handshake parsed`，其中 `protocol` 表示实际协议 |
| 两种入口成功连上目标 | TUN 或 Mixed | `direct dial connected`，其中 `remote_address` 是实际连接的地址 |

使用 `socks5://` 时 curl 在本地解析域名。使用 `socks5h://` 时 curl 将域名交给 xtun 解析。两者都使用 SOCKS5 CONNECT。

## 启动参数

| 参数或环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `-listen` | `:7890` | Mixed 的 TCP 监听地址。修改它只影响显式代理入口 |
| `-log-file` | 未设置 | 日志文件路径。设置后日志写入该文件，未设置时输出到终端 |
| `-bypass-mark` | `0x100` | 直连出站套接字使用的 `SO_MARK`，需要与主机策略路由和防火墙规则一致 |
| `-webui` | `127.0.0.1:9090` | 管理页面和 API 的监听地址。传入 `-webui ""` 关闭控制台和管理 API，终端日志仍然输出 |
| `-trusted-proxy` | `127.0.0.0/8`、`::1` | 允许发送 PROXY 头的 IP 或 CIDR。可重复指定，显式配置会替换默认列表 |
| `XTUN_WEBUI_SECRET` | 未设置 | WebUI 和管理 API 的访问密钥。监听非回环地址时必须设置 |

审计事件使用 `slog` 输出，事件名为 `audit event`，与普通运行日志使用同一输出目标。设置 `-log-file` 后，审计事件也会写入该日志文件。事件包含会话 ID、客户端和前置代理地址、入口、目标域名、最终 IP、协议、策略 ID、结果、原因、流量、持续时间和配置版本。

`-bypass-mark` 配置直连出站套接字使用的 `SO_MARK`，默认值为 `0x100`。该值必须与主机策略路由或防火墙中用于绕过透明拦截的标记一致，例如 `-bypass-mark 0x200`。

项目提供了 [systemd 服务文件](deploy/xtun.service)。安装二进制到 `/usr/local/bin/xtun` 后，可执行下面的命令启用服务。

```sh
sudo install -m 0644 deploy/xtun.service /etc/systemd/system/xtun.service
sudo systemctl daemon-reload
sudo systemctl enable --now xtun
```

### Mixed 协议

**Mixed 允许客户端携带代理凭据，任何用户名和密码都能通过。** 无凭据也可连接。认证成功后，目标地址无效或拨号失败仍会返回相应的连接错误。请通过监听地址或防火墙限制访问，WebUI 的密钥只保护管理端。

| 协议 | 行为 |
| --- | --- |
| HTTP | 接受绝对 URL，忽略 `Proxy-Authorization`，保留目标服务的 `Authorization`。每条连接处理一个请求 |
| HTTP CONNECT | 忽略代理认证头，拨号成功后返回 200 并建立 TCP 隧道 |
| SOCKS4 / SOCKS4a | 忽略 `USERID`，协议没有独立的密码字段。支持 CONNECT，SOCKS4a 可传递域名 |
| SOCKS5 | 支持 CONNECT 和 UDP ASSOCIATE，目标可以是 IPv4、IPv6 或域名。优先协商无认证，选用用户名密码时丢弃凭据并立即回复认证成功 |
| PROXY protocol v1 / v2 | 同一端口自动识别可选的前置代理头，支持携带客户端地址的 TCP 连接 |

SOCKS5 客户端通过 Mixed 的 TCP 端口发起 UDP ASSOCIATE，并向应答中的 `BND.ADDR` 和 `BND.PORT` 发送 UDP 报文。每条关联使用独立的临时 UDP 端口。客户端需要保持 TCP 控制连接，断开后 xtun 释放中继端口并关闭该关联下的所有 UDP 会话。

中继按控制连接的客户端 IP 校验来源。请求中指定了 UDP 源端口时只接受该端口的报文，端口为零时使用首个有效报文的源端口。xtun 丢弃格式错误或 `FRAG` 非零的报文。

同一条关联可以同时访问多个目标。xtun 按目标建立直连 UDP 会话，每条关联最多同时维护 1024 个目标。控制台按目标统计有效载荷的流量，可以单独断开某个目标。透明 UDP 由 TUN 入口处理。xtun 不使用 HTTP 或 SOCKS 上游。

### 接入前置代理

如果前置代理位于 `192.0.2.10`，同时还要信任本机 IPv4 和 IPv6 代理，可按下面的方式启动。请替换示例 IP，并限制能访问 Mixed 端口的客户端。

```sh
sudo ./bin/xtun -listen :7890 \
  -trusted-proxy 192.0.2.10 \
  -trusted-proxy 127.0.0.0/8 \
  -trusted-proxy ::1
```

可信代理报告的客户端地址会显示在连接详情中。拨号目标仍由 HTTP 或 SOCKS 请求决定。来自非可信地址的 PROXY 头会被拒绝，未发送 PROXY 头的普通客户端仍能接入。**`-trusted-proxy` 只约束 PROXY 头的来源。**

## 连接管理与日志

控制台默认每秒刷新，显示最近 60 秒的客户端侧和目标侧收发速率。四个方向均以 xtun 为参照，按实际读取或写入的字节数累计。

| `traffic` 字段 | 方向 |
| --- | --- |
| `inbound_rx` | 客户端 → xtun |
| `outbound_tx` | xtun → 目标，对应 `upload` |
| `outbound_rx` | 目标 → xtun，对应 `download` |
| `inbound_tx` | xtun → 客户端 |

TCP 隧道从握手后的转发数据开始计数，UDP 统计解封装后的数据报载荷。明文 HTTP 统计请求和目标响应的消息字节，重写头部会改变两侧字节数。代理本地生成的错误响应和直接由内核放行的流量不计入。

- **定位连接**。按 TUN 或 Mixed、TCP 或 UDP 筛选，再搜索来源、目标或会话 ID。点击目标地址，选择 **查看会话日志**。
- **查看代理拓扑**。查看 Mixed 直连入口、前置代理入口、TUN 透明入口的活跃连接数及四向速率。点击 **查看连接** 可筛选该路径，详情显示请求目标和实际拨号地址。透明入口区域显示最近一次同步的 LAN、WAN、TUN 和 TC 挂载方向。
- **断开连接**。可以取消正在拨号或转发的会话。**断开全部** 会影响所有活跃会话，包括筛选结果之外的连接。
- **查看日志**。可暂停刷新、筛选级别、搜索 `trace_id=42` 或导出筛选结果为 JSONL。**清空视图** 只清空当前页面。

进程在内存中保留最近 256 条已关闭连接和 1,024 条日志，重启后清空。TC 不采集逐包事件，TUN 按会话记录日志。日志包含地址、端口和域名，分享前请脱敏。

### 管理 API

默认情况下，本机用户无需密码即可查看日志和断开连接。在启动进程的环境中设置 `XTUN_WEBUI_SECRET` 可启用认证。使用 sudo 时请确认该变量已传给 xtun，启动日志 `webui started` 中应出现 `authentication=true`。

浏览器使用 HTTP Basic 登录，用户名可填 `xtun`，密码填密钥。API 也接受 `Authorization: Bearer <密钥>`。控制台使用明文 HTTP，远程管理建议保持回环监听并通过 SSH 隧道访问。以下命令适用于默认配置。

```sh
api=http://127.0.0.1:9090/api
curl --noproxy '*' "$api/connections?history=1"
curl --noproxy '*' "$api/traffic"
curl --noproxy '*' "$api/topology"
```

| 方法 | 路径 | 结果 |
| --- | --- | --- |
| GET | `/api/connections` | 活跃会话、路径、实际拨号地址及累计流量。加 `?history=1` 包含已关闭记录 |
| GET | `/api/traffic` | 累计上传和下载字节数 `upload`、`download`，以及四向计数 `traffic` |
| GET | `/api/topology` | Mixed 监听地址、最近一次同步的网卡及 TC 方向、各代理路径的活跃会话数和累计四向计数 |
| GET | `/api/logs?after=0` | 返回日志 `records`、最新游标 `cursor` 和被覆盖的记录数 `lost`。下一次把 `cursor` 作为 `after` |
| DELETE | `/api/connections/{id}` | 请求断开指定会话，ID 必须大于零 |
| DELETE | `/api/connections` | 请求断开全部活跃会话 |

## 流量路径

```mermaid
flowchart LR
    TC["TC eBPF"] -->|重定向| TUN["TUN / mipstack"]
    TC -->|放行| Kernel["内核网络栈"]
    Client["HTTP / SOCKS 客户端"] --> Mixed["Mixed 握手"]
    TUN --> Session["session.Handler"]
    Mixed --> Session
    Session -->|直连| Target["目标服务"]
```

1. **选择网卡**。xtun 从主路由表选择可用默认路由中 metric 最低的网卡作为 WAN，在该网卡的 ingress 和 egress 同时挂载 TC。单网卡机器的入口和出口都可以是 `eth0`。符合条件的其他 LAN 网卡只挂载 ingress。
2. **配置 TUN**。设备名为 `xtun`，MTU 为 `1500`。设备没有 IPv4 地址时自动添加 `198.18.0.1/32`，让内核能够接收本机 IPv4 回包。请预留该地址。xtun 不修改默认路由，也不自动配置内核转发、NAT 或防火墙。
3. **处理透明会话**。TC 将符合条件的 TCP、UDP 包重定向到 TUN。内置的 mipstack 处理 IPv4、IPv6 和传输层会话，响应包经同一 TUN 写回内核。发往本机地址、默认直连网段和其他协议的包由内核继续处理。
4. **防止重复拦截**。Mixed 和 TUN 共用会话处理器。出站拨号器为直连套接字和 DNS 查询设置 `SO_MARK=0x100`，TC 放行带此标记的出站流量。

默认直连网段包括 IPv4 私网、组播、有限广播，以及 IPv6 唯一本地地址、链路本地地址和组播。完整列表见[直连网段配置](internal/control/bpf_manager.go)。接口、地址或路由发生变化时，xtun 会重新探测并同步挂载。

## 故障排查

### curl 一直等待

先确定请求的入口，再按 `trace_id` 查看同一会话的日志。

| 观察到的现象 | 下一步 |
| --- | --- |
| 没有 `network configuration synced` | 查看 `gateway failed` 和 `tc filter attach failed`，确认 TUN、权限和默认路由 |
| 普通请求没有 TUN 会话 | 核对实际出口和 TC 挂载的网卡，检查目标是否为本机地址、是否命中直连网段，以及出站流量是否带有防环路标记 |
| 已有 `tun session requested`，没有后续拨号 | 查找 `tcp handshake failed` 或 `udp endpoint failed` |
| 已收到会话，未连上目标 | 查找同一 `trace_id` 的 `direct dial failed`，检查目标地址、DNS 和拨号错误 |
| 已有 `direct dial connected`，客户端仍未收到数据 | 查看连接详情的上下行字节数，结束后检查 `tcp relay finished` 或 `udp relay finished` 的 `direction`、`bytes` 和 `reason` |

入站和直连出站通常有不同的 `flow_id`。可以通过相同的 `trace_id` 对照 `tun session requested` 或 `mixed connection accepted` 与 `direct dial connected`。审计事件中的 `session_id` 与该会话的 `trace_id` 相同。

### 启动时报 file exists

强制结束进程可能留下仍指向旧 TUN 的 TC 过滤器。旧 TUN 消失后，相关流量可能中断，直到下次启动完成恢复。

重启时 xtun 核对过滤器名称、eBPF 程序名称和标签，并读取原程序配置中的 TUN 索引。确认旧接口已消失后，程序会替换对应过滤器并记录 `stale tc filter replaced`。若旧接口仍存在、升级后程序标签变化或归属无法确认，xtun 会保留已有过滤器并报告冲突。

可用以下只读命令核对当前状态。将 `eth0` 换成实际 WAN 网卡，重点查看优先级 `41000`、句柄 `0x7874` 的 `xtun_lan` 和 `xtun_wan`。同一 `clsact` 队列可能还挂有其他程序的过滤器，避免直接删除整个队列。

```sh
ip route show default
ip -br addr show
tc filter show dev eth0 ingress
tc filter show dev eth0 egress
```

## 开发入口

| 需要修改的部分 | 源码 |
| --- | --- |
| 启动参数、组件组装 | [cmd/xtun](cmd/xtun) |
| TC 分类、网卡探测和挂载恢复 | [internal/kern/redirect.c](internal/kern/redirect.c) · [internal/control](internal/control) |
| 设备收发、用户态协议栈和代理协议 | [internal/inbound/tun](internal/inbound/tun) · [internal/mipstack](internal/mipstack) · [internal/inbound/mixed](internal/inbound/mixed) |
| 会话转发、直连拨号 | [internal/session](internal/session) · [internal/outbound](internal/outbound) |
| 连接统计、日志关联和控制台 | [internal/monitor](internal/monitor) · [internal/trace](internal/trace) · [internal/webui](internal/webui) |

`make check` 重新生成 eBPF 绑定、运行 `go vet` 并构建 `bin/xtun`。`make clean` 清理二进制文件和生成的绑定。其他目标见 [Makefile](Makefile)。
