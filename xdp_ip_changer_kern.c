/*
 * xdp_ip_changer_kern.c (BCC 호환 버전)
 *
 * 기능: XDP hook을 사용하여 네트워크 인터페이스로 들어오는 모든 IPv4 패킷의
 * 출발지 IP 주소를 1.1.1.1로 변경하고, 이에 맞춰 L3/L4 체크섬을 수정합니다.
 * 환경: 이 코드는 BCC(BPF Compiler Collection) 프레임워크에서 사용하도록 작성되었습니다.
 */

// =====================================================================================
// 1. 헤더 파일 포함 (Header Inclusion)
// =====================================================================================
// C 코드에서 사용하는 데이터 구조체(struct), 상수(constant) 등을 사용하기 위해
// 커널에 정의된 헤더 파일들을 포함합니다.
//
// [가이드라인] 특정 구조체(예: struct iphdr)가 어떤 헤더에 있는지 확인하는 가장 좋은 방법은
// Linux Kernel 소스 코드 검색 사이트인 Elixir Bootlin (https://elixir.bootlin.com)에서
// 구조체 이름을 직접 검색하는 것입니다.

#include <uapi/linux/bpf.h>      // BPF 관련 핵심 정의가 포함됩니다. (예: struct xdp_md, XDP_PASS)
#include <uapi/linux/if_ether.h> // 이더넷 헤더(struct ethhdr)와 프로토콜 상수(ETH_P_IP)를 위함.
#include <uapi/linux/ip.h>       // IPv4 헤더(struct iphdr)를 위함.
#include <uapi/linux/tcp.h>      // TCP 헤더(struct tcphdr)를 위함.
#include <uapi/linux/udp.h>      // UDP 헤더(struct udphdr)를 위함.
#include <uapi/linux/in.h>       // 프로토콜 번호 상수(IPPROTO_TCP, IPPROTO_UDP)를 위함.


// =====================================================================================
// 2. 바이트 순서(Endianness) 변환 매크로 정의
// =====================================================================================
// 네트워크 통신은 '빅 엔디안' 방식을 표준으로 사용하지만, 대부분의 PC CPU(Intel, AMD)는
// '리틀 엔디안' 방식을 사용합니다. 따라서 네트워크로 데이터를 보내거나 패킷 데이터를
// 해석할 때 이 둘을 변환해줘야 합니다.
//
// [가이드라인] 이 개념에 대한 가장 정확한 정보는 리눅스 맨 페이지에 있습니다.
// Source: 터미널에서 `man byteorder` 명령어를 실행해 보세요.

#ifndef bpf_htonl // 만약 bpf_htonl이 정의되지 않았다면,
#define bpf_htonl(x) __builtin_bswap32(x) // 32비트 값의 바이트 순서를 뒤집는 컴파일러 내장 함수로 정의합니다. (Host to Network Long)
#endif
#ifndef bpf_htons // 만약 bpf_htons가 정의되지 않았다면,
#define bpf_htons(x) __builtin_bswap16(x) // 16비트 값의 바이트 순서를 뒤집는 컴파일러 내장 함수로 정의합니다. (Host to Network Short)
#endif


// =====================================================================================
// 3. 상수 정의 (Constant Definition)
// =====================================================================================
// 변경할 새로운 출발지 IP 주소(1.1.1.1)를 상수로 정의합니다.
// bpf_htonl()을 사용하여 컴파일 시점에 네트워크 바이트 순서로 변환합니다.
#define NEW_SADDR bpf_htonl(0x01010101)


// =====================================================================================
// 4. 호환성을 위한 커스텀 체크섬 수정 함수
// =====================================================================================
// 오래된 커널은 bpf_l3_csum_replace 같은 최신 헬퍼 함수를 지원하지 않습니다.
// bpf_csum_diff 헬퍼 함수를 사용하여 체크섬을 수정하는 로직을 직접 구현하면
// 거의 모든 커널 버전과 호환됩니다.
//
// `static inline`: BPF 프로그램에서 함수를 정의할 때 사용하는 표준적인 키워드입니다.
//   - `static`: 이 함수의 사용 범위를 현재 파일로 제한하여 이름 충돌을 방지합니다.
//   - `inline`: 컴파일러가 함수 호출 대신, 함수 코드를 그 자리에 복사-붙여넣기 하도록 하여
//             성능을 최적화하고 BPF 검증기(Verifier)의 함수 호출 제약을 우회합니다.
//
// [가이드라인] 이 함수의 핵심인 `bpf_csum_diff`의 동작 방식은 BPF 헬퍼 함수 맨 페이지에
// 상세히 설명되어 있습니다.
// Source: 터미널에서 `man bpf-helpers` 명령어를 실행하고 `bpf_csum_diff`를 검색해 보세요.

static inline void csum_replace4(__sum16 *csum, __be32 from, __be32 to) {
    // 1단계: bpf_csum_diff를 사용해 기존 값(from)과 새 값(to)의 체크섬 차이를 계산합니다.
    __s64 diff = bpf_csum_diff(&from, sizeof(from), &to, sizeof(to), 0);
    if (diff != 0) {
        // 2단계: 1단계에서 얻은 차이(diff)를 실제 체크섬 필드(*csum)에 적용(덧셈)합니다.
        bpf_csum_diff(NULL, 0, csum, sizeof(__sum16), diff);
    }
}


// =====================================================================================
// 5. 메인 XDP 프로그램 함수
// =====================================================================================
// 이 함수가 XDP hook에 연결되어 패킷이 들어올 때마다 실행되는 메인 로직입니다.
int xdp_ip_changer(struct xdp_md *ctx) {
    // `ctx`는 커널이 XDP 프로그램에게 전달하는 메타데이터입니다.
    // 패킷 데이터의 시작 주소(data)와 끝 주소(data_end)를 가져옵니다.
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    // --- 이더넷 헤더 파싱 및 유효성 검사 ---
    // 패킷의 가장 바깥쪽은 이더넷 헤더입니다.
    struct ethhdr *eth = data;

    // [중요] BPF 경계 검사(Boundary Check): BPF 프로그램이 패킷의 끝을 넘어선 메모리에
    // 접근하는 것을 방지해야 합니다. BPF 검증기는 이런 검사가 없으면 프로그램을 로드하지 않습니다.
    // "현재 포인터 + 읽을 크기 > 데이터의 끝" 인지 항상 확인해야 합니다.
    if ((void *)eth + sizeof(*eth) > data_end) {
        return XDP_PASS; // 패킷이 너무 짧으면 처리하지 않고 커널로 올립니다.
    }

    // 이더넷 프레임의 프로토콜 타입이 IPv4(0x0800)가 아니면 처리하지 않습니다.
    // `bpf_htons`를 사용해 네트워크 바이트 순서로 된 값과 비교합니다.
    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    // --- IP 헤더 파싱 및 유효성 검사 ---
    // 이더넷 헤더 바로 뒤에 IP 헤더가 위치합니다.
    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)ip + sizeof(*ip) > data_end) { // 최소 IP 헤더 크기(20바이트)만큼의 공간이 있는지 확인.
        return XDP_PASS;
    }
    
    // IP 헤더의 'IHL'(Internet Header Length) 필드는 헤더 길이를 4바이트 단위로 나타냅니다.
    // IP 옵션이 포함된 경우 헤더가 20바이트보다 길 수 있으므로, 정확한 길이를 계산해야 합니다.
    __u32 ip_header_len = ip->ihl * 4;
    if ((void *)ip + ip_header_len > data_end) { // 계산된 실제 헤더 길이만큼 공간이 있는지 확인.
        return XDP_PASS;
    }

    // --- IP 주소 변경 및 체크섬 수정 ---
    __be32 old_saddr = ip->saddr; // 나중에 체크섬 계산에 사용하기 위해 기존 IP 주소를 저장합니다.
    __be32 new_saddr = NEW_SADDR;
    
    // 출발지 IP 주소를 새로운 주소로 덮어씁니다.
    ip->saddr = new_saddr;

    // L3(IP) 체크섬을 수정합니다. IP 주소가 바뀌었으므로 체크섬도 반드시 바뀌어야 합니다.
    csum_replace4(&ip->check, old_saddr, new_saddr);

    // --- L4 프로토콜 처리 (TCP/UDP) ---
    // L4(TCP/UDP) 체크섬은 'Pseudo-header'라는 가상 헤더를 기반으로 계산되는데,
    // 여기에는 출발지/목적지 IP 주소가 포함됩니다. 따라서 IP 주소가 바뀌면 L4 체크섬도
    // 반드시 다시 계산해야 합니다.
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + ip_header_len; // IP 헤더 바로 뒤에 TCP 헤더가 있습니다.
        if ((void *)tcp + sizeof(*tcp) <= data_end) {    // TCP 헤더 공간이 있는지 확인.
            csum_replace4(&tcp->check, old_saddr, new_saddr); // TCP 체크섬 수정.
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + ip_header_len; // IP 헤더 바로 뒤에 UDP 헤더가 있습니다.
        if ((void *)udp + sizeof(*udp) <= data_end) {    // UDP 헤더 공간이 있는지 확인.
            // UDP 체크섬은 선택사항이라 0일 수 있습니다. 0이 아닐 때만 수정합니다.
            if (udp->check != 0) {
                csum_replace4(&udp->check, old_saddr, new_saddr); // UDP 체크섬 수정.
            }
        }
    }

    // `XDP_PASS`: 패킷 처리를 완료했으며, 이 (수정된) 패킷을 커널의 네트워크 스택으로
    // 계속 전달하라는 의미입니다. 패킷을 버리려면 `XDP_DROP`을 반환합니다.
    return XDP_PASS;
}

// =====================================================================================
// 6. 라이선스 명시
// =====================================================================================
// eBPF 프로그램이 커널에 로드되려면 GPL 호환 라이선스를 명시해야 합니다.
// 이는 일부 강력한 BPF 헬퍼 함수들이 GPL 라이선스를 가진 프로그램만 사용할 수 있도록
// 제한되어 있기 때문입니다. BCC에서는 `char LICENSE[]` 변수 선언으로 이를 처리합니다.
//
// [가이드라인] 라이선스 정책은 BPF 헬퍼 함수 맨 페이지에 설명되어 있습니다.
// Source: 터미널에서 `man bpf-helpers`를 실행하고 'LICENSE' 섹션을 확인해 보세요.
char LICENSE[] = "GPL";
