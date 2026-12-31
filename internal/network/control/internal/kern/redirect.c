//go:build ignore
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct config { __u32 tun_ifindex; __u32 bypass_mark; __u32 wan_has_mac; __u32 wan_ifindex; };
struct ip_key { __u32 family; __u8 addr[16]; };
struct udp_reply {
    __u8 local[16], peer[16];
    __u32 family;
    __be16 local_port, peer_port;
    __u32 fragment_id;
    __u32 fragmented;
};

struct transport_header {
    __u32 offset;
    __u32 fragment_id;
    __u8 more_fragments;
    __u8 later_fragment;
};

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct config); } config_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct ip_key); __type(value, __u8); } local_ip_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_SK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, __u32); } local_tcp_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 32768); __type(key, struct udp_reply); __type(value, __u64); } udp_reply_map SEC(".maps");

static __always_inline int parse_eth(struct __sk_buff *skb, void *data, void *end,
                                      int has_mac, __u16 *proto) {
    if (!has_mac) {
        *proto = skb->protocol;
        return 0;
    }
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end) return -1;
    if (eth->h_dest[0] & 1) return -1;
    *proto = eth->h_proto;
    if (*proto == bpf_htons(ETH_P_8021Q) || *proto == bpf_htons(ETH_P_8021AD)) {
        struct { __u16 tci; __u16 proto; } *vlan = data + sizeof(*eth);
        if ((void *)(vlan + 1) > end) return -1;
        *proto = vlan->proto;
        return sizeof(*eth) + sizeof(*vlan);
    }
    return sizeof(*eth);
}

static __always_inline __u8 parse_ipv6_transport(struct __sk_buff *skb, __u8 next,
                                                  __u32 offset, __u32 length,
                                                  struct transport_header *l4) {
    __u32 start = offset;
    __u32 end = offset + length;
    int seen_fragment = 0;
    if (end > skb->len) return IPPROTO_NONE;

    // 至多解析八个扩展头后识别 TCP、UDP 或 ICMPv6。
    #pragma clang loop unroll(disable)
    for (int i = 0; i <= 8; i++) {
        if (next == IPPROTO_TCP || next == IPPROTO_UDP || next == IPPROTO_ICMPV6) {
            if (end - offset < (next == IPPROTO_TCP ? 20 : 8)) return IPPROTO_NONE;
            l4->offset = offset;
            return next;
        }
        if (i == 8 || end - offset < 8) return IPPROTO_NONE;

        switch (next) {
        case IPPROTO_HOPOPTS:
            if (offset != start) return IPPROTO_NONE;
            break;
        case IPPROTO_ROUTING:
        case IPPROTO_DSTOPTS:
        case IPPROTO_FRAGMENT:
            break;
        default:
            // TUN 协议栈无法处理的扩展头交给主机。
            return IPPROTO_NONE;
        }

        __u8 header[8];
        if (bpf_skb_load_bytes(skb, offset, header, sizeof(header))) return IPPROTO_NONE;
        __u32 size = ((__u32)header[1] + 1) * 8;
        if (next == IPPROTO_FRAGMENT) {
            if (seen_fragment) return IPPROTO_NONE;
            seen_fragment = 1;
            size = 8;
            l4->later_fragment = header[2] || (header[3] & 0xf8);
            l4->more_fragments = header[3] & 1;
            __builtin_memcpy(&l4->fragment_id, header + 4, sizeof(l4->fragment_id));
            // 分片使用每个分片都携带的下一报头类型，首片另可读取端口。
            if (l4->later_fragment || l4->more_fragments) {
                l4->offset = offset + size;
                return header[0];
            }
        } else if (next == IPPROTO_ROUTING && header[3]) {
            // IPv6 路由头由当前中间节点处理。
            return IPPROTO_NONE;
        }
        if (size > end - offset) return IPPROTO_NONE;
        offset += size;
        next = header[0];
    }
    return IPPROTO_NONE;
}

static __always_inline int local_tcp_connect(struct bpf_sock *sk) {
    if (!sk) return 0;
    // 只记录本机主动打开的 TCP 套接字，记录随套接字关闭释放。
    __u64 flags = sk->state == BPF_TCP_SYN_SENT ? BPF_SK_STORAGE_GET_F_CREATE : 0;
    return bpf_sk_storage_get(&local_tcp_map, sk, 0, flags) != 0;
}

static __always_inline int local_udp_reply(struct __sk_buff *skb, int ingress, int off,
                                           struct ip_key *dst, struct transport_header *l4) {
    struct udp_reply key = { .family = dst->family };
    __u32 src_off = dst->family == 4 ? offsetof(struct iphdr, saddr) : offsetof(struct ipv6hdr, saddr);
    __u8 *src = ingress ? key.peer : key.local;
    if (dst->family == 4) {
        if (bpf_skb_load_bytes(skb, off + src_off, src, 4)) return 0;
    } else {
        if (bpf_skb_load_bytes(skb, off + src_off, src, 16)) return 0;
    }
    __builtin_memcpy(ingress ? key.local : key.peer, dst->addr, sizeof(dst->addr));

    __u64 now = bpf_ktime_get_ns();
    if (l4->later_fragment) {
        if (ingress) return 0;
        key.fragmented = 1;
        key.fragment_id = l4->fragment_id;
        __u64 *until = bpf_map_lookup_elem(&udp_reply_map, &key);
        return until && now < *until;
    }

    __be16 ports[2];
    if (bpf_skb_load_bytes(skb, l4->offset, ports, sizeof(ports))) return 0;
    key.local_port = ports[ingress ? 1 : 0];
    key.peer_port = ports[ingress ? 0 : 1];
    if (ingress) {
        // UDP 没有握手，记录发往本机的报文以识别同一对端的回包。
        __u64 until = now + 120 * 1000000000ULL;
        bpf_map_update_elem(&udp_reply_map, &key, &until, BPF_ANY);
        return 0;
    }

    __u64 *until = bpf_map_lookup_elem(&udp_reply_map, &key);
    if (!until || now >= *until) return 0;
    if (l4->more_fragments) {
        // 后续分片只携带 IP 层标识，沿用首片的放行决定。
        key.fragmented = 1;
        key.fragment_id = l4->fragment_id;
        key.local_port = key.peer_port = 0;
        __u64 fragment_until = now + 30 * 1000000000ULL;
        bpf_map_update_elem(&udp_reply_map, &key, &fragment_until, BPF_ANY);
    }
    return 1;
}

static __always_inline int classify(struct __sk_buff *skb, int ingress) {
    struct config *c = bpf_map_lookup_elem(&config_map, &(__u32){0});
    if (!c || !c->tun_ifindex) return TC_ACT_OK;
    if (!ingress && (skb->ingress_ifindex == c->tun_ifindex || skb->mark == c->bypass_mark))
        return TC_ACT_OK;
    if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST)
        return TC_ACT_OK;

    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    __u16 proto;
    int has_mac = skb->ifindex == c->wan_ifindex ? c->wan_has_mac : 1;
    int off = parse_eth(skb, data, end, has_mac, &proto);
    if (off < 0) return TC_ACT_OK;

    struct ip_key dst = {};
    struct transport_header l4 = {};
    __u8 transport;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = data + off;
        if ((void *)(ip + 1) > end || ip->ihl < 5) return TC_ACT_OK;
        transport = ip->protocol;
        dst.family = 4;
        if (bpf_skb_load_bytes(skb, off + offsetof(struct iphdr, daddr), dst.addr, 4))
            return TC_ACT_OK;
        if ((dst.addr[0] >= 224 && dst.addr[0] <= 239) ||
            (dst.addr[0] == 255 && dst.addr[1] == 255 && dst.addr[2] == 255 && dst.addr[3] == 255))
            return TC_ACT_OK;
        l4.offset = off + ip->ihl * 4;
        l4.fragment_id = ip->id;
        l4.later_fragment = (ip->frag_off & bpf_htons(0x1fff)) != 0;
        l4.more_fragments = (ip->frag_off & bpf_htons(0x2000)) != 0;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = data + off;
        if ((void *)(ip + 1) > end) return TC_ACT_OK;
        dst.family = 6;
        if (bpf_skb_load_bytes(skb, off + offsetof(struct ipv6hdr, daddr), dst.addr, 16))
            return TC_ACT_OK;
        if (dst.addr[0] == 0xff || (dst.addr[0] == 0xfe && (dst.addr[1] & 0xc0) == 0x80))
            return TC_ACT_OK;
        transport = parse_ipv6_transport(skb, ip->nexthdr, off + sizeof(*ip),
                                         bpf_ntohs(ip->payload_len), &l4);
    } else {
        return TC_ACT_OK;
    }

    if (transport != IPPROTO_TCP && transport != IPPROTO_UDP) {
        // 只接管完整单播 Echo Request。错误、回显应答、NDP 和 MLD 仍由内核处理。
        if ((!ingress && skb->ingress_ifindex) ||
            l4.later_fragment || l4.more_fragments) return TC_ACT_OK;
        if (transport != (dst.family == 4 ? IPPROTO_ICMP : IPPROTO_ICMPV6)) return TC_ACT_OK;
        __u8 echo[8];
        if (bpf_skb_load_bytes(skb, l4.offset, echo, sizeof(echo))) return TC_ACT_OK;
        if (echo[0] != (dst.family == 4 ? 8 : 128) || echo[1]) return TC_ACT_OK;
    }
    if (bpf_map_lookup_elem(&local_ip_map, &dst)) {
        if (ingress && transport == IPPROTO_UDP)
            local_udp_reply(skb, 1, off, &dst, &l4);
        return TC_ACT_OK;
    }

    if (!ingress && !skb->ingress_ifindex) {
        // SO_MARK 是套接字级的防环路标记。只要 socket 仍带该标记，
        // 防火墙对 skb->mark 的后续改写也不应让同一连接再次进入 TUN。
        struct bpf_sock *sk = skb->sk;
        if (sk) sk = bpf_sk_fullsock(sk);
        if (sk && sk->mark == c->bypass_mark) return TC_ACT_OK;
        if (transport == IPPROTO_TCP && !local_tcp_connect(sk)) return TC_ACT_OK;
        if (transport == IPPROTO_UDP && local_udp_reply(skb, 0, off, &dst, &l4)) return TC_ACT_OK;
    }

    // 转到 TUN 发送队列，内核自动去掉链路头，保留完整的 IP 头。
    return bpf_redirect(c->tun_ifindex, 0);
}

SEC("classifier") int tc_lan_ingress(struct __sk_buff *skb) {
    return classify(skb, 1);
}

SEC("classifier") int tc_wan_egress(struct __sk_buff *skb) {
    return classify(skb, 0);
}

char LICENSE[] SEC("license") = "GPL";
