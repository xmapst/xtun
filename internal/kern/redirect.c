//go:build ignore
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct config { __u32 tun_ifindex; __u32 bypass_mark; __u32 wan_has_mac; __u32 wan_ifindex; };
struct ip_key { __u32 family; __u8 addr[16]; };
struct lpm_key { __u32 prefixlen; __u8 addr[16]; };

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct config); } config_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct ip_key); __type(value, __u8); } local_ip_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 8192); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct lpm_key); __type(value, __u8); } direct_cidr_map SEC(".maps");

static __always_inline int parse_eth(struct __sk_buff *skb, void *data, void *end,
                                      int has_mac, __u16 *proto) {
    if (!has_mac) {
        *proto = skb->protocol;
        return 0;
    }
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end) return -1;
    *proto = eth->h_proto;
    if (*proto == bpf_htons(ETH_P_8021Q) || *proto == bpf_htons(ETH_P_8021AD)) {
        struct { __u16 tci; __u16 proto; } *vlan = data + sizeof(*eth);
        if ((void *)(vlan + 1) > end) return -1;
        *proto = vlan->proto;
        return sizeof(*eth) + sizeof(*vlan);
    }
    return sizeof(*eth);
}

static __always_inline int classify(struct __sk_buff *skb, int ingress) {
    struct config *c = bpf_map_lookup_elem(&config_map, &(__u32){0});
    if (!c || !c->tun_ifindex) return TC_ACT_OK;
    if (!ingress && (skb->mark == c->bypass_mark || skb->ingress_ifindex == c->tun_ifindex))
        return TC_ACT_OK;

    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    __u16 proto;
    int has_mac = skb->ifindex == c->wan_ifindex ? c->wan_has_mac : 1;
    int off = parse_eth(skb, data, end, has_mac, &proto);
    if (off < 0) return TC_ACT_OK;

    struct ip_key dst = {};
    __u8 transport;
    int l4off = 0;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = data + off;
        if ((void *)(ip + 1) > end || ip->ihl < 5) return TC_ACT_OK;
        transport = ip->protocol;
        dst.family = 4;
        __builtin_memcpy(dst.addr, &ip->daddr, 4);
        if (!(ip->frag_off & bpf_htons(0x3fff)) && !(dst.addr[0] >= 224 && dst.addr[0] <= 239) &&
            ip->daddr != bpf_htonl(0xffffffff))
            l4off = off + ip->ihl * 4;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = data + off;
        if ((void *)(ip + 1) > end) return TC_ACT_OK;
        transport = ip->nexthdr;
        dst.family = 6;
        __builtin_memcpy(dst.addr, &ip->daddr, 16);
        if (dst.addr[0] != 0xff && !(dst.addr[0] == 0xfe && (dst.addr[1] & 0xc0) == 0x80))
            l4off = off + sizeof(*ip);
    } else {
        return TC_ACT_OK;
    }

    if (transport != IPPROTO_TCP && transport != IPPROTO_UDP) return TC_ACT_OK;
    if (bpf_map_lookup_elem(&local_ip_map, &dst)) return TC_ACT_OK;

    struct lpm_key key = { .prefixlen = dst.family == 4 ? 32 : 128 };
    __builtin_memcpy(key.addr, dst.addr, sizeof(key.addr));
    if (bpf_map_lookup_elem(&direct_cidr_map, &key)) {
        // 私网内可路由的单播 DNS 也交给 TUN 处理。
        if (l4off && skb->pkt_type != PACKET_BROADCAST && skb->pkt_type != PACKET_MULTICAST) {
            __be16 dport;
            if (bpf_skb_load_bytes(skb, l4off + 2, &dport, sizeof(dport)) == 0 && dport == bpf_htons(53))
                return bpf_redirect(c->tun_ifindex, 0);
        }
        if (ingress) skb->mark = c->bypass_mark;
        return TC_ACT_OK;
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
