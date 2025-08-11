// synsock_kern.c
// eBPF SOCKET_FILTER: 닫힌 포트 포함 TCP SYN(ACK=0)만 userspace로 전달

#include <uapi/linux/bpf.h>
#include <uapi/linux/if_ether.h>
#include <uapi/linux/ip.h>
#include <uapi/linux/tcp.h>
#include <uapi/linux/if_vlan.h>
#include <linux/in.h>   // IPPROTO_TCP

#ifndef bpf_ntohs
#define bpf_ntohs(x) __builtin_bswap16(x)
#endif
#ifndef bpf_htons
#define bpf_htons(x) __builtin_bswap16(x)
#endif

static __always_inline int parse_eth(struct __sk_buff *skb, __u16 *proto, __u32 *off)
{
    // ethertype는 이더넷 헤더 12바이트 위치
    if (skb->len < 14) return -1;
    bpf_skb_load_bytes(skb, 12, proto, sizeof(*proto));
    *off = 14;

    // 최대 2단 VLAN 태그 처리 (구조체 사용 없이 4바이트씩 전진)
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (*proto == bpf_htons(ETH_P_8021Q) || *proto == bpf_htons(ETH_P_8021AD)) {
            if (*off + 4 > skb->len) return -1;
            // VLAN 태그 내 encapsulated proto는 태그 시작+2 위치
            bpf_skb_load_bytes(skb, *off + 2, proto, sizeof(*proto));
            *off += 4;
        } else {
            break;
        }
    }
    return 0;
}

int syn_filter(struct __sk_buff *skb)
{
    __u16 eth_proto = 0;
    __u32 off = 0;

    if (parse_eth(skb, &eth_proto, &off) < 0) return 0;
    if (eth_proto != bpf_htons(ETH_P_IP)) return 0;

    // IPv4 고정부 확인
    if (off + sizeof(struct iphdr) > skb->len) return 0;

    __u8 vihl = 0;
    bpf_skb_load_bytes(skb, off, &vihl, 1);
    if ((vihl >> 4) != 4) return 0;

    __u32 ihl = (vihl & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr)) return 0;
    if (off + ihl + sizeof(struct tcphdr) > skb->len) return 0;

    __u8 proto = 0;
    bpf_skb_load_bytes(skb, off + 9, &proto, 1);
    if (proto != IPPROTO_TCP) return 0;

    // TCP flags 바이트(데이터오프셋/플래그에서 13번째 오프셋)
    __u8 flags = 0;
    bpf_skb_load_bytes(skb, off + ihl + 13, &flags, 1);

    // 스캔 시도 = SYN=1 && ACK=0
    if (!(flags & 0x02) /* SYN */) return 0;
    if (flags & 0x10)   /* ACK */  return 0;

    // 매칭된 패킷을 userspace로 전달 (전체 길이 반환)
    return skb->len;
}
