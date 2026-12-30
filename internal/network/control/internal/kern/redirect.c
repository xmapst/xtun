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

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct config); } config_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct ip_key); __type(value, __u8); } local_ip_map SEC(".maps");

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
                                                  __u32 offset, __u32 length) {
    __u32 start = offset;
    __u32 end = offset + length;
    int seen_fragment = 0;
    if (end > skb->len) return IPPROTO_NONE;

    // 至多解析八个扩展头后识别 TCP 或 UDP。
    #pragma clang loop unroll(disable)
    for (int i = 0; i <= 8; i++) {
        if (next == IPPROTO_TCP || next == IPPROTO_UDP) {
            if (end - offset < (next == IPPROTO_TCP ? 20 : 8)) return IPPROTO_NONE;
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

        __u8 header[4];
        if (bpf_skb_load_bytes(skb, offset, header, sizeof(header))) return IPPROTO_NONE;
        __u32 size = ((__u32)header[1] + 1) * 8;
        if (next == IPPROTO_FRAGMENT) {
            if (seen_fragment) return IPPROTO_NONE;
            seen_fragment = 1;
            size = 8;
            // 所有分片必须走相同路径，只使用每个分片都携带的下一报头类型。
            if (header[2] || (header[3] & 0xf9)) return header[0];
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

static __always_inline int classify(struct __sk_buff *skb, int ingress) {
    struct config *c = bpf_map_lookup_elem(&config_map, &(__u32){0});
    if (!c || !c->tun_ifindex) return TC_ACT_OK;
    // 本机发出的包没有入接口，包含 SSH 等本机服务的回包。
    if (!ingress && (!skb->ingress_ifindex || skb->ingress_ifindex == c->tun_ifindex ||
                     skb->mark == c->bypass_mark))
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
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = data + off;
        if ((void *)(ip + 1) > end) return TC_ACT_OK;
        dst.family = 6;
        if (bpf_skb_load_bytes(skb, off + offsetof(struct ipv6hdr, daddr), dst.addr, 16))
            return TC_ACT_OK;
        if (dst.addr[0] == 0xff || (dst.addr[0] == 0xfe && (dst.addr[1] & 0xc0) == 0x80))
            return TC_ACT_OK;
        transport = parse_ipv6_transport(skb, ip->nexthdr, off + sizeof(*ip),
                                         bpf_ntohs(ip->payload_len));
    } else {
        return TC_ACT_OK;
    }

    if (transport != IPPROTO_TCP && transport != IPPROTO_UDP) return TC_ACT_OK;
    if (bpf_map_lookup_elem(&local_ip_map, &dst)) return TC_ACT_OK;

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
