# xtun

xtun 是一个 Linux 代理。它可以通过 TC eBPF 和 TUN 透明接收 TCP、UDP 流量，也可以在同一个 Mixed 端口接收 HTTP 和 SOCKS 请求。两种入口同时启动，共用连接管理、流量统计和内嵌 WebUI。

默认从本机直连目标。WebUI 可以查看流量、连接和代理路径，并配置 HTTP CONNECT 或 SOCKS5 上游、会话路由及 DNS。

[快速开始](#快速开始) · [验证两种入口](#验证两种入口) · [启动参数](#启动参数) · [路由配置](#路由配置) · [连接管理与日志](#连接管理与日志) · [流量路径](#流量路径) · [故障排查](#故障排查)

## 快速开始

在 Linux 上构建。准备 Go（[go.mod](go.mod) 当前要求 1.27.4）、Make、支持 BPF 的 Clang/LLVM、Linux UAPI 和 libbpf 头文件。构建时会生成 eBPF 绑定，程序已内嵌对应架构的 eBPF 对象和 WebUI 静态资源。

```sh
make build
./bin/xtun -h
```

运行环境需要可用的 `/dev/net/tun`，以及配置网卡、挂载 TC eBPF 和设置 `SO_MARK` 的权限。自动选择 WAN 时还需要主路由表中的默认路由。首次运行建议使用隔离网络或本地终端，挂载 TC 可能影响已有连接。

```sh
sudo ./bin/xtun -listen 127.0.0.1:7890
```

- 示例将 Mixed 绑定到 IPv4 回环地址。省略 `-listen` 时默认监听 `:7890`，**Mixed 不验证客户端身份**。
- 看到 `gateway ready` 后，打开 [本机控制台](http://127.0.0.1:9090/)。此时 TUN 已启动，TC 已完成首次同步。
- 使用 Ctrl+C 或 SIGTERM 停止。正常退出时 xtun 按程序 ID 移除自己的过滤器，并清理本实例创建且已空闲的 `clsact` 队列。

## 验证两种入口

保持 xtun 运行。透明请求可从网关本机或经过 xtun 网关的客户端发出。Mixed 示例在网关本机执行。`ip-api.com` 可换成自己控制的 HTTP 地址。

```sh
url=http://ip-api.com/json

# 在网关本机或客户端运行，忽略环境变量中的代理设置
curl --max-time 15 --noproxy '*' "$url"

# 在网关本机运行，显式指定 Mixed
curl --max-time 15 --noproxy '' -x http://127.0.0.1:7890 "$url"
curl --max-time 15 --noproxy '' -x socks4a://127.0.0.1:7890 "$url"
curl --max-time 15 --noproxy '' -x socks5://127.0.0.1:7890 "$url"
curl --max-time 15 --noproxy '' -x socks5h://127.0.0.1:7890 "$url"
```

在 **连接管理** 中选择 **全部** 或 **已关闭**，短连接结束后也能查看。透明请求显示原始目标 IP，识别到的域名会另行记录。

| 请求 | 预期入口 | 确认路径的日志 |
| --- | --- | --- |
| 普通 curl，目标经过已挂载的网卡且符合重定向条件 | TUN | `tun session requested`，其中 `destination` 为原始目标地址 |
| HTTP、SOCKS4a、SOCKS5 或 SOCKS5h | Mixed | `mixed handshake parsed`，其中 `protocol` 表示实际协议 |
| 两种入口成功建立出站 | TUN 或 Mixed | `outbound dial connected`，其中 `outbound` 是出站类型，`remote_address` 是套接字对端 |

使用 `socks5://` 时 curl 在本地解析域名。使用 `socks5h://` 时 curl 将域名交给 xtun，xtun 直连时本地解析，使用上游时把域名交给上游。两者都使用 SOCKS5 CONNECT。

## 启动参数

| 参数 | 默认值 | 用途 |
| --- | --- | --- |
| `-listen` | `:7890` | Mixed 的 TCP 监听地址。修改它只影响显式代理入口 |
| `-log-file` | 未设置 | 日志文件路径。设置后日志写入该文件，未设置时输出到终端 |
| `-storage` | `/var/lib/xtun` | 持久化数据目录。多实例为各实例指定独立目录 |
| `-webui` | `127.0.0.1:9090` | 管理页面和 API 的监听地址。传入 `-webui ""` 关闭控制台和管理 API，终端日志仍然输出 |
| `-wan` | `auto` | 透明入口的 WAN 接口名。使用 `auto` 时按主路由表的默认路由选择 |
| `-lan` | `auto` | 使用 `auto` 自动探测，`none` 禁用额外 LAN 挂载，或填写逗号分隔的接口名，例如 `br0,eth1` |
| `-check-config` | 关闭 | 校验 `-storage` 中的配置和接口选择参数后退出。失败返回非零状态 |

省略 `-wan` 和 `-lan` 时自动选卡。网关本机新发起、经过 WAN 的单播 TCP 和 UDP 请求也适用透明路由规则。SSH 等本机 TCP 服务的回包和启动前已建立的 TCP 连接由系统网络处理。

审计事件使用 `slog` 输出，事件名为 `audit event`，与普通运行日志使用同一输出目标。设置 `-log-file` 后，审计事件也会写入该日志文件。事件包含会话 ID、客户端和前置代理地址、入口、出站类型、上游地址、目标域名、已知的最终 IP、协议、策略 ID、结果、原因、流量、持续时间和配置版本。

项目提供了 [systemd 服务文件](deploy/xtun.service)。服务启动前执行 `xtun -check-config`，并等待 TUN 启动和 TC 首次同步成功后完成启动。可以用 `./bin/xtun -check-config -storage /path/to/config` 校验其他目录，校验阶段无需启动监听器或挂载 TC。安装二进制到 `/usr/local/bin/xtun` 后，可执行下面的命令启用服务。

```sh
sudo install -m 0644 deploy/xtun.service /etc/systemd/system/xtun.service
sudo systemctl daemon-reload
sudo systemctl enable --now xtun
```

## 路由配置

WebUI 的 **路由** 页面按顺序展示匹配条件、出站和兜底，可直接编辑规则或切换到源码。Mixed 和 TUN 会话从上到下匹配，未命中时使用必填的 `fallback` 出站。试算会高亮流程中的命中分支，语法错误可定位到源码。

```text
# 同一函数的候选值任一匹配即可
domain(suffix: corp.example, full: dns.example.net) -> DIRECT
sip(192.168.1.0/24) && l4proto(tcp) && dport(25, 465, 587) -> REJECT
entry(tun) && !domain(example.net) && dip(203.0.113.0/24) -> REJECT
fallback: DIRECT
```

每条规则用 `->` 指定出站，使用 `&&` 要求所有条件同时满足，`!` 反转整个函数的匹配结果。参数列表可以换行，`#` 后为注释。包含标点的字符串可用单引号或双引号包裹，例如 `domain(regex: '(cdn|media)\.example$')`。

| 函数 | 匹配字段 |
| --- | --- |
| `domain` | 域名。支持 `full:`、`suffix:`、`keyword:`、`regex:`，省略前缀时按后缀匹配 |
| `dip` / `ip`、`sip` | 目标或来源的 IPv4、IPv6 地址或 CIDR |
| `dport` / `port`、`sport` | 目标或来源端口，支持 `80, 443, 8000-8080` |
| `l4proto` | `tcp` 或 `udp` |
| `ipversion` | 目标 IP 版本 `4` 或 `6` |
| `dscp` | TUN 会话首包的 DSCP，支持十进制和十六进制，例如 `dscp(46, 0x04)` |
| `entry`、`protocol`、`inport` | xtun 的入口、入站协议和 Mixed 监听端口。例如 `entry(mixed) && protocol(socks5) && inport(7890)` |

IP 条件匹配会话已有的地址。Mixed TCP 收到可信 PROXY 头时，`sip` 和 `sport` 使用其中声明的客户端地址。透明 DNS 接管优先于会话路由。

规则可使用具名上游及内置出站 `DIRECT`、`REJECT`。HTTP CONNECT 出站须在规则中限定 TCP，例如 `l4proto(tcp) && dport(443) -> office`。兜底需支持 TCP 和 UDP。SOCKS5 的 UDP 出站要求上游启用 UDP ASSOCIATE。上游 URL 可含认证信息，URL 中的保留字符须百分号编码。HTTP Basic 和 SOCKS5 用户名密码认证通过明文代理连接传输。

Mixed 的 TCP 监听、HTTP CONNECT 和 SOCKS5 上游握手、DNS 的 TCP 连接会尝试使用 TCP Fast Open（TFO）。双方支持且已缓存 Cookie 时，握手首包可以随 SYN 发送。内核不支持时自动沿用普通 TCP。xtun 不修改系统的 `net.ipv4.tcp_fastopen` 设置。`DIRECT` 直连保持普通 TCP，兼容服务端先发数据的协议。

命中 `REJECT` 后会话在目标解析和拨号前结束。Mixed HTTP 和 CONNECT 返回 403，SOCKS TCP 返回协议拒绝，SOCKS5 UDP 丢弃报文。TUN TCP 重置连接，TUN UDP 回复 ICMP 端口不可达。

`routes.json` 和 `PUT /api/routing` 接收包含版本和文本的 JSON 对象。旧规则数组需改写为文本。

```json
{"revision":0,"rules":"domain(example.net) -> REJECT\nfallback: DIRECT\n"}
```

当域名可能改变首条命中的规则时，TUN TCP 最多读取前 16 KiB，等待至多 40 ms，从 TLS ClientHello 的 SNI 或明文 HTTP 的 Host 识别域名。识别结果用于匹配，拨号仍使用原始 IP 和端口，预读字节会随会话转发。没有识别到域名时按已有的会话信息匹配。

每条新会话在选定出站后立即记录一条 `INFO` 级别的 `route selected` 日志，包含客户端 `source`、请求目标 `destination`、规则 `rule_id`、路由版本 `route_revision` 和出站 `outbound_name`。规则编号对应配置中的规则顺序，例如 `rule-1`。`default` 表示使用显式配置的兜底出站，`dns-hijack` 表示透明 DNS 接管。可在 **运行日志** 中搜索客户端 IP、`rule_id=rule-1` 或 `outbound_name=office`，并用 `trace_id` 关联后续拨号和转发日志。

每个配置页面在 `-storage` 目录中有一个文件。

| 页面 | 文件 | 内容 |
| --- | --- | --- |
| 路由规则 | `routes.json` | 规则文本和兜底出站 |
| 上游代理 | `upstreams.json` | 具名上游及完整 URL，含认证凭据 |
| DNS | `dns.json` | 上游池及包含兜底的查询规则文本 |
| 通用设置 | `settings.json` | 防环路标记及可信前置代理 |

每个文件独立维护版本和保存。后端校验出站引用后，以 `0600` 权限原子替换对应文件。删除上游前，需要先移除对它的引用。API 和运行日志不会返回上游凭据。路由规则、上游和 DNS 更新对新会话生效，已建立的会话继续使用原出站。

首次保存前使用默认值。重启时自动加载已保存的文件，文件无效时启动报错。旧版的合并 `routes.json` 需要按上表拆分后使用。

### 路由试算

在 **路由规则 → 路由试算** 输入入口、协议和带端口的目标，可选填源 IP 或 IP 加端口。以 IP 为目标的 TUN TCP 可另填识别域名，Mixed 试算可填实际的入站类型和监听端口。可用已保存的规则或当前草稿，草稿引用已保存的出站。试算针对进入会话路由的流量，结果显示命中的规则、出站和逐条匹配原因。

```sh
curl --noproxy '*' -sS http://127.0.0.1:9090/api/routing/trace \
  -H 'Content-Type: application/json' \
  -d '{"entry":"tun","network":"tcp","source":"192.168.1.10","destination":"203.0.113.10:443","domain":"example.com"}'
```

API 可用 `draft` 字符串提交待试算的规则文本，省略时使用已保存的规则。响应的 `rule_id` 和 `outbound` 是最终选择，`rules` 从首条规则列到首个命中，每条附带源行号，最多显示 256 条。透明 DNS 接管直接返回 `dns-hijack`。

### DNS

**配置 → DNS** 分为 **查询规则**、**Hosts 绑定**、**上游池** 三个标签页，通过 **保存 DNS** 一起提交。查询规则可在流程图和源码之间切换。默认配置的自定义上游池为空，规则为 `fallback: DIRECT`。内置 `DIRECT` 使用系统 DNS 配置，并给 xtun 的 DNS 套接字设置防环路标记。添加和编辑自定义上游池时，每个 URL 使用独立输入框。每个池可混用以下传输方式，端口可省略。

| 传输 | URI | 默认端口 |
| --- | --- | --- |
| DoH | `https://dns.example.com/dns-query` | 443 |
| DoT | `tls://dns.example.com` | 853 |
| UDP | `udp://192.0.2.53` | 53 |
| TCP | `tcp://192.0.2.53` | 53 |
| UDP 后备 TCP | `tcp+udp://192.0.2.53` | 53 |

DoH 的默认路径为 `/dns-query`。加密传输校验证书，URI 中的域名由系统解析器引导解析。IPv6 URI 需加方括号，例如 `tcp://[2001:db8::53]:5353`。单播 IP 或 IP 加端口仍可直接填写，这种写法跟随客户端传输。显式 `udp://` 在收到截断应答时尝试 TCP，`tcp+udp://` 收到截断应答或遇到 UDP 失败时都尝试 TCP。

DNS 查询规则按顺序求值，支持 `qname(...)` 和 `qtype(...)`。`qname` 与路由的 `domain` 使用相同的匹配方式，`qtype` 支持 `A`、`AAAA`、`TYPE65` 等名称或编号。代理服务器域名、直连目标域名和透明接管的查询共用规则及 `fallback`。透明 DNS 接管处理经 TC 进入 TUN 的传统单播 TCP/UDP 53，回包保留客户端访问的服务器地址。

如果系统 DNS 指向本机的转发服务，例如 `127.0.0.53`，可让该服务的上游套接字绕过透明接管，或将 xtun 的 DNS 兜底指向配置了上游 IP 的池，避免转发循环。

透明查询选用 `DIRECT` 时，使用系统解析器可查询的 `A`、`AAAA`、`CNAME`、`MX`、`NS`、`PTR`、`SRV` 和 `TXT` 记录生成零 TTL 应答。可将 `HTTPS`、`SVCB` 或需要原始 DNS 应答的查询分流到自定义上游池。

**Hosts 绑定** 优先于 DNS 查询规则。可绑定精确域名或 `*.example.com`。通配符匹配子域名，精确域名优先，多个通配符匹配时采用后缀最长的一项。一条绑定可填写多个 IPv4 和 IPv6 地址，按查询类型返回相应地址。域名重定向返回 CNAME，目标域名继续匹配 Hosts 和 DNS 查询规则。

```text
qname(full: proxy.example.net) -> primary
qname(example.com) && qtype(AAAA) -> office
fallback: DIRECT
```

每个池最多配置 8 个地址，支持顺序故障转移、轮询和并发择快。

每个池可设置缓存容量，单位为条，范围为 0 到 65536，默认为 0。条目按应答 TTL 过期，缓存命中的 TTL 随时间递减。容量满时按 FIFO 淘汰最早写入的条目，查询命中保持原入队顺序。

`dns.json` 和 `PUT /api/dns` 使用同一格式，`rules` 为包含 `fallback` 的查询规则文本。

```json
{
  "revision": 0,
  "pools": [
    {"name": "primary", "servers": ["https://dns.google/dns-query", "tls://one.one.one.one"], "strategy": "failover"},
    {"name": "office", "servers": ["tcp+udp://192.0.2.53:5353"], "strategy": "round-robin", "cache_size": 256}
  ],
  "hosts": [
    {"name": "*.svc.example", "addresses": ["192.0.2.10", "192.0.2.11", "2001:db8::10"]},
    {"name": "portal.example", "target": "login.svc.example"}
  ],
  "rules": "qname(full: proxy.example.net) -> primary\nqname(example.com) && qtype(AAAA) -> office\nfallback: DIRECT\n"
}
```

最多可配置 18 个池和 128 条查询规则。

### 通用设置

配置保存在 `-storage` 目录的 `settings.json`。

- **防环路标记** 是直连、上游代理和 DNS 套接字的 `SO_MARK`，默认 `0x100`。它需要与主机策略路由或防火墙用于绕过透明拦截的标记一致。保存后重启 xtun，拨号器和 TC 一起使用新标记。
- **可信前置代理** 每行填一个 IP 或 CIDR。默认信任回环和常见 IPv4 私网。保存后新的 Mixed 握手会使用新列表，留空会拒绝全部 PROXY 头。

## Mixed 入口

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

同一条关联可以同时访问多个目标。xtun 按目标建立 UDP 会话，每条关联最多同时维护 1024 个目标。控制台按目标统计有效载荷的流量，可以单独断开某个目标。透明 UDP 由 TUN 入口处理。

### 接入前置代理

如果前置代理位于 `192.0.2.10`，同时还要信任本机 IPv4 和 IPv6 代理，在 **通用设置** 的可信前置代理中填写以下地址并保存。请替换示例 IP，并限制能访问 Mixed 端口的客户端。

```text
192.0.2.10
127.0.0.0/8
::1
```

可信代理报告的客户端地址会显示在连接详情中。拨号目标仍由 HTTP 或 SOCKS 请求决定。来自非可信地址的 PROXY 头会被拒绝，未发送 PROXY 头的普通客户端仍能接入。

## 连接管理与日志

控制台首页 **网关总览** 显示活跃连接、实时流量、网关入口和最近会话。页面默认每秒刷新，流量图覆盖最近 60 秒，可点击图例筛选四个方向。四个方向均以 xtun 为参照，按实际读取或写入的字节数累计。

| `traffic` 字段 | 方向 |
| --- | --- |
| `inbound_rx` | 客户端 → xtun |
| `outbound_tx` | xtun → 目标，对应 `upload` |
| `outbound_rx` | 目标 → xtun，对应 `download` |
| `inbound_tx` | xtun → 客户端 |

TCP 隧道从握手后的转发数据开始计数，UDP 统计解封装后的数据报载荷。明文 HTTP 统计请求和目标响应的消息字节，重写头部会改变两侧字节数。代理本地生成的错误响应不计入转发流量。

- **定位连接**。按会话状态、入口和协议筛选，再搜索来源、目标、出站或规则。点击目标地址打开连接详情，可选择 **查看会话日志**。
- **查看代理拓扑**。Mixed 直接接入、可信前置代理接入和 TUN 透明接入各显示一次，共用的入口节点下分支显示各出站的活跃连接数和四向速率。连接详情显示命中的规则、配置版本、请求目标以及已知的实际目标或上游套接字对端。透明入口区域显示最近一次同步的 LAN、WAN、TUN 和 TC 挂载方向。
- **断开连接**。可以取消正在拨号或转发的会话。**断开全部** 会影响所有活跃会话，包括筛选结果之外的连接。
- **查看日志**。可筛选 **路由决策** 或日志级别、搜索 `trace_id=42`，也可导出筛选结果为 JSONL。**清空视图** 只清空当前页面。

进程在内存中保留最近 256 条已关闭连接和 1,024 条日志，重启后清空。TC 不采集逐包事件，TUN 按会话记录日志。日志包含地址、端口和域名，分享前请脱敏。

### 管理 API

WebUI 和管理 API 无需登录。默认监听 `127.0.0.1:9090`，指定 `-webui :9090` 可监听所有接口。能连接到该端口的客户端可查看日志、修改配置和断开会话。以下命令适用于默认监听地址。

```sh
api=http://127.0.0.1:9090/api
curl --noproxy '*' "$api/connections?history=1"
curl --noproxy '*' "$api/traffic"
curl --noproxy '*' "$api/topology"
```

| 方法 | 路径 | 结果 |
| --- | --- | --- |
| GET | `/api/connections` | 活跃会话、路径、`outbound`、已知的实际目标或 `upstream_peer` 及累计流量。加 `?history=1` 包含已关闭记录 |
| GET | `/api/traffic` | 累计上传和下载字节数 `upload`、`download`，以及四向计数 `traffic` |
| GET | `/api/topology` | Mixed 监听地址、默认出站、网卡与 TC 方向、会话路径 |
| GET | `/api/routing` | 脱敏的上游、规则和 DNS 快照。`rules_revision`、`upstreams_revision` 和 `dns.revision` 分别表示对应文件版本 |
| PUT | `/api/routing` | 保存 `revision` 和 `rules` 文本，返回更新后的快照 |
| PUT | `/api/upstreams` | 保存 `revision` 和 `upstreams`。同名上游的空 `url` 保留原值 |
| POST | `/api/routing/trace` | 用已保存的规则或草稿试算匹配过程 |
| PUT | `/api/dns` | 保存 `revision`、`pools` 和含 `fallback` 的 `rules` 文本。各池支持 `servers`、`strategy` 和 `cache_size` |
| GET | `/api/settings` | 当前 `revision`、保存的 `bypass_mark` 和 `trusted_proxies`，以及生效中的 `active_bypass_mark` |
| PUT | `/api/settings` | 保存 `revision`、`bypass_mark` 和 `trusted_proxies` |
| GET | `/api/logs?after=0` | 返回日志 `records`、最新游标 `cursor` 和被覆盖的记录数 `lost`。下一次把 `cursor` 作为 `after` |
| DELETE | `/api/connections/{id}` | 请求断开指定会话，ID 必须大于零 |
| DELETE | `/api/connections` | 请求断开全部活跃会话 |

PUT 请求携带本页读取到的文件版本，提交旧版本时返回 `409`。DNS 策略取值为 `failover`、`round-robin` 或 `parallel`。

## 流量路径

```mermaid
flowchart LR
    TC["TC eBPF"] -->|重定向| TUN["TUN / mipstack"]
    TC -->|放行| Kernel["内核网络栈"]
    Client["HTTP / SOCKS 客户端"] --> Mixed["Mixed 握手"]
    TUN --> Session["session.Handler"]
    Mixed --> Session
    Session --> Router["会话路由"]
    Router -->|直连| Target["目标服务"]
    Router --> Upstream["HTTP CONNECT / SOCKS5 上游"] --> Target
    Router -->|DNS 劫持| DNS["DNS 上游"]
```

1. **选择网卡**。自动模式从主路由表选择可用默认路由中 metric 最低的网卡作为 WAN。也可通过 `-wan` 和 `-lan` 指定网卡。WAN 在 ingress 和 egress 同时挂载 TC，额外 LAN 只挂载 ingress。单网卡可传 `-wan eth0 -lan eth0`，共用 `eth0` 上的挂载。
2. **配置 TUN**。设备名为 `xtun`，MTU 为 `1500`。设备没有 IPv4 地址时自动添加 `198.18.0.1/32`，让内核能够接收本机 IPv4 回包。请预留该地址。如果 TUN 使用严格的 IPv4 反向路径过滤，xtun 将该接口的 `rp_filter` 设置为宽松模式（`2`），以接收源地址路由通常指向 WAN 的回包。xtun 不修改默认路由，也不自动配置内核转发、NAT 或防火墙。
3. **处理透明会话**。TC 将符合条件的单播 TCP、UDP 包重定向到 TUN，包括经过网关的私网单播和本机经 WAN 发起的请求。内置的 mipstack 处理 IPv4、IPv6 和传输层会话，响应包经同一 TUN 写回内核。发往本机地址的流量、SSH 等本机服务的回包、广播、组播、IPv6 链路本地流量及未接管的协议由内核继续处理。UDP 回包以已挂载网卡收到的请求为依据，记录有效期为 120 秒。
4. **防止重复拦截**。Mixed 和 TUN 共用会话处理器。通用连接建立器为直连套接字、上游连接和 DNS 查询设置网络配置中的 `SO_MARK`，TC 放行带此标记的出站流量。直连和上游节点分别使用其配置的 DNS 池，并共享连接超时、TCP 双栈回退和实际对端检查。

接口、地址或路由发生变化时，xtun 会重新探测并同步挂载。

## 故障排查

### curl 一直等待

先确定请求的入口，再按 `trace_id` 查看同一会话的日志。

| 观察到的现象 | 下一步 |
| --- | --- |
| 没有 `network configuration synced` | 查看 `gateway failed` 和 `tc filter attach failed`，确认 TUN、权限和默认路由 |
| 普通请求没有 TUN 会话 | 核对实际出口和 TC 挂载的网卡，检查目标是否为本机地址，以及出站流量是否带有防环路标记 |
| 已有 `tun session requested`，没有后续拨号 | 查找 `tcp handshake failed` 或 `udp endpoint failed` |
| 已收到会话，出站失败 | 查找同一 `trace_id` 的 `outbound dial failed`，检查目标、DNS、上游地址和认证配置 |
| 已有 `outbound dial connected`，客户端仍未收到数据 | 查看连接详情的上下行字节数，结束后检查 `tcp relay finished` 或 `udp relay finished` 的 `direction`、`bytes` 和 `reason` |

入站和出站通常有不同的 `flow_id`。可以通过相同的 `trace_id` 对照 `tun session requested` 或 `mixed connection accepted` 与 `outbound dial connected`。审计事件中的 `session_id` 与该会话的 `trace_id` 相同。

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
| 命令行参数、进程入口 | [cmd/xtun](cmd/xtun) |
| 网关组件组装 | [internal/gateway](internal/gateway) |
| Mixed 和 TUN 入口、会话转发、路由规则和出站协议 | [internal/proxy](internal/proxy) |
| 通用连接建立器、DNS、用户态协议栈和网络控制 | [internal/network](internal/network) |
| TC 分类、网卡探测和挂载恢复 | [redirect.c](internal/network/control/internal/kern/redirect.c) · [internal/network/control](internal/network/control) |
| 网关设置和配置文件读写 | [internal/config](internal/config) |
| 连接统计和日志关联 | [internal/telemetry](internal/telemetry) |
| 控制台和管理 API | [internal/webui](internal/webui) |

`make check` 重新生成 eBPF 绑定、运行 `go vet` 并构建 `bin/xtun`。

`make clean` 清理二进制文件和生成的绑定。其他目标见 [Makefile](Makefile)。
