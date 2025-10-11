#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/udp.h>
#include <uapi/linux/in.h>

#ifndef bpf_htonl
#define bpf_htonl(x) __builtin_bswap32(x)
#endif
#ifndef bpf_htons
#define bpf_htons(x) __builtin_bswap16(x)
#endif

#define NEW_SADDR bpf_htonl(0x01010101)

static inline void csum_replace4(__sum16 *csum, __be32 from, __be32 to) {
    __s64 diff = bpf_csum_diff(&from, sizeof(from), &to, sizeof(to), 0);
    if (diff != 0) {
        bpf_csum_diff(NULL, 0, csum, sizeof(__sum16), diff);
    }
}

int xdp_ip_changer(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)eth + sizeof(*eth) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)ip + sizeof(*ip) > data_end) {
        return XDP_PASS;
    }
    
    __u32 ip_header_len = ip->ihl * 4;
    if ((void *)ip + ip_header_len > data_end) {
        return XDP_PASS;
    }

    __be32 old_saddr = ip->saddr;
    __be32 new_saddr = NEW_SADDR;
    
    ip->saddr = new_saddr;

    csum_replace4(&ip->check, old_saddr, new_saddr);

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip_header_len;
        if ((void *)tcp + sizeof(*tcp) <= data_end) {
            csum_replace4(&tcp->check, old_saddr, new_saddr);
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip_header_len;
        if ((void *)udp + sizeof(*udp) <= data_end) {
            if (udp->check != 0) {
                csum_replace4(&udp->check, old_saddr, new_saddr);
            }
        }
    }

    return XDP_PASS;
}
