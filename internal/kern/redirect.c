//go:build ignore
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct config { __u32 tun_ifindex; __u32 bypass_mark; __u32 wan_has_mac; __u32 wan_ifindex; __u32 trace; };
struct ip_key { __u32 family; __u8 addr[16]; };
struct lpm_key { __u32 prefixlen; __u8 addr[16]; };

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct config); } config_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096); __type(key, struct ip_key); __type(value, __u8); } local_ip_map SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 8192); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, struct lpm_key); __type(value, __u8); } direct_cidr_map SEC(".maps");

static __always_inline int local_ip(void *data, void *data_end, __u16 proto, __u32 off) {
    struct ip_key k = {}; 
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *h = data + off; if ((void *)(h + 1) > data_end) return 0;
        k.family = 4; __builtin_memcpy(k.addr, &h->daddr, 4);
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *h6 = data + off; if ((void *)(h6 + 1) > data_end) return 0;
        k.family = 6; __builtin_memcpy(k.addr, &h6->daddr, 16);
    } else return 0;
    return bpf_map_lookup_elem(&local_ip_map, &k) != 0;
}
static __always_inline int direct_ip(void *data, void *data_end, __u16 proto, __u32 off) {
    struct lpm_key k = {};
    if (proto == bpf_htons(ETH_P_IP)) { struct iphdr *h=data+off; if ((void *)(h+1)>data_end) return 0; k.prefixlen=32; __builtin_memcpy(k.addr,&h->daddr,4); }
    else if (proto == bpf_htons(ETH_P_IPV6)) { struct ipv6hdr *h6=data+off; if ((void *)(h6+1)>data_end) return 0; k.prefixlen=128; __builtin_memcpy(k.addr,&h6->daddr,16); }
    else return 0;
    return bpf_map_lookup_elem(&direct_cidr_map, &k) != 0;
}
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

// 仅上报报头元数据，跟踪缓冲区写入失败不影响转发。
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} trace_events SEC(".maps");

enum decision { TO_TUN, LOCAL, DIRECT, MARKED, FROM_TUN, OTHER };
struct trace_event {
    __u32 ifindex, mark, len, tun_ifindex;
    __u8 src[16], dst[16];
    __u16 sport, dport;
    __u8 family, transport, ingress, reason, flags, pad[3];
};

static __always_inline int classify(struct __sk_buff *skb, int ingress) {
    struct config *c = bpf_map_lookup_elem(&config_map, &(__u32){0});
    if (!c || !c->tun_ifindex) return TC_ACT_OK;
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    __u16 proto;
    int has_mac = skb->ifindex == c->wan_ifindex ? c->wan_has_mac : 1;
    int off = parse_eth(skb, data, end, has_mac, &proto);
    if (off < 0) return TC_ACT_OK;

    struct trace_event e = {};
    __u32 l4;
    int fragment = 0;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = data + off;
        if ((void *)(ip + 1) > end || ip->ihl < 5) return TC_ACT_OK;
        e.family = 4;
        e.transport = ip->protocol;
        l4 = off + ip->ihl * 4;
        fragment = ip->frag_off & bpf_htons(0x1fff);
        __builtin_memcpy(e.src, &ip->saddr, 4);
        __builtin_memcpy(e.dst, &ip->daddr, 4);
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = data + off;
        if ((void *)(ip + 1) > end) return TC_ACT_OK;
        e.family = 6;
        e.transport = ip->nexthdr;
        l4 = off + sizeof(*ip);
        __builtin_memcpy(e.src, &ip->saddr, 16);
        __builtin_memcpy(e.dst, &ip->daddr, 16);
    } else {
        return TC_ACT_OK;
    }

    if (e.transport != IPPROTO_TCP && e.transport != IPPROTO_UDP)
        e.reason = OTHER;
    else if (!ingress && skb->mark == c->bypass_mark)
        e.reason = MARKED;
    else if (!ingress && skb->ingress_ifindex == c->tun_ifindex)
        e.reason = FROM_TUN;
    else if (local_ip(data, end, proto, off))
        e.reason = LOCAL;
    else if (direct_ip(data, end, proto, off)) {
        e.reason = DIRECT;
        if (ingress) skb->mark = c->bypass_mark;
    } else
        e.reason = TO_TUN;

    if (c->trace) {
        __u8 *hdr = data + l4;
        if (!fragment && e.reason != OTHER && (void *)(hdr + 4) <= end) {
            e.sport = ((__u16)hdr[0] << 8) | hdr[1];
            e.dport = ((__u16)hdr[2] << 8) | hdr[3];
            if (e.transport == IPPROTO_TCP && (void *)(hdr + 14) <= end)
                e.flags = hdr[13];
        }
        e.ifindex = skb->ifindex;
        e.mark = skb->mark;
        e.len = skb->len;
        e.ingress = ingress;
        e.tun_ifindex = c->tun_ifindex;
        bpf_perf_event_output(skb, &trace_events, BPF_F_CURRENT_CPU, &e, sizeof(e));
    }
    // 转到 TUN 发送队列，内核自动去掉链路头，保留完整的 IP 头。
    if (e.reason == TO_TUN) return bpf_redirect(c->tun_ifindex, 0);
    return TC_ACT_OK;
}

SEC("classifier") int tc_lan_ingress(struct __sk_buff *skb) {
    return classify(skb, 1);
}

SEC("classifier") int tc_wan_egress(struct __sk_buff *skb) {
    return classify(skb, 0);
}

char LICENSE[] SEC("license") = "GPL";
