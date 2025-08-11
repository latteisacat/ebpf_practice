#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse, socket, struct, time, signal, sys, os, subprocess
from collections import defaultdict
from bcc import BPF

# ===== 탐지 파라미터 =====
WINDOW_SEC = 1
THRESHOLD_UNIQUE_PORTS = 10
VERBOSE = True

# ===== SNMP Trap 설정 =====
ENABLE_SNMP = True
SNMP_MANAGER = "172.26.35.4"
SNMP_COMM = "public"            # v2c community
TRAP_OID_IN = "1.3.6.1.4.1.99999.0.20"   # 임의 enterprise OID (Inbound scan)
MSG_OID     = "1.3.6.1.4.1.99999.1.20"   # 메시지 varbind
SRC_OID     = "1.3.6.1.4.1.99999.1.21"   # SRC IP string
COUNT_OID   = "1.3.6.1.4.1.99999.1.22"   # 고유 포트 개수 (INTEGER)

# 간단 레이트리밋: 같은 SRC에 대해 최소 N초 간격으로만 Trap 전송
TRAP_COOLDOWN_PER_SRC_SEC = 5

def ntoa(u32_be):
    return socket.inet_ntoa(struct.pack("!I", u32_be))

def now_bucket():
    return int(time.time() // WINDOW_SEC)

def send_trap(src_str: str, uniq_ports: int, window_sec: int):
    if not ENABLE_SNMP:
        return
    msg = (f"Inbound scan attempt: SRC={src_str}, "
           f"unique dst-ports in {window_sec}s >= {THRESHOLD_UNIQUE_PORTS}")
    try:
        subprocess.run([
            "snmptrap", "-v2c", "-c", SNMP_COMM, SNMP_MANAGER, "",
            TRAP_OID_IN,
            MSG_OID,  "s", msg,
            SRC_OID,  "s", src_str,
            COUNT_OID,"i", str(uniq_ports),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except Exception as e:
        # SNMP 실패해도 탐지는 계속
        print(f"[!] snmptrap failed: {e}")

def parse_ipv4_tcp(pkt):
    if len(pkt) < 14: return None
    eth_proto = struct.unpack_from("!H", pkt, 12)[0]
    off = 14

    # VLAN (최대 2단)
    for _ in range(2):
        if eth_proto in (0x8100, 0x88a8):
            if len(pkt) < off + 4: return None
            eth_proto = struct.unpack_from("!H", pkt, off + 2)[0]
            off += 4
        else:
            break

    if eth_proto != 0x0800:  # IPv4
        return None

    if len(pkt) < off + 20: return None
    vihl = pkt[off]
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or len(pkt) < off + ihl + 20:
        return None

    proto = pkt[off + 9]
    if proto != 6:  # TCP
        return None

    saddr = struct.unpack_from("!I", pkt, off + 12)[0]
    daddr = struct.unpack_from("!I", pkt, off + 16)[0]
    toff = off + ihl
    sport, dport = struct.unpack_from("!HH", pkt, toff)
    flags = pkt[toff + 13]
    # 커널 필터에서 SYN && !ACK만 올려주도록 되어 있으니 여기선 그대로 반환
    return saddr, daddr, sport, dport, flags

def main():
    ap = argparse.ArgumentParser(description="Inbound TCP scan attempt detector (socket filter + SNMP)")
    ap.add_argument("--dev", required=True, help="NIC name (e.g., enp2s0)")
    args = ap.parse_args()

    with open("synsock_kern.c") as f:
        src = f.read()
    b = BPF(text=src)
    fn = b.load_func("syn_filter", BPF.SOCKET_FILTER)

    # BCC가 raw socket 생성 & attach
    BPF.attach_raw_socket(fn, args.dev)
    rsock = socket.fromfd(fn.sock, socket.PF_PACKET, socket.SOCK_RAW, socket.htons(3))
    os.set_blocking(rsock.fileno(), True)

    state = {}              # src_ip(u32_be) -> (bucket, set(unique dports))
    last_trap_ts = {}       # src_str -> last send time (for cooldown)

    def cleanup(*_):
        print("\n[!] Exiting…")
        try:
            rsock.close()
        finally:
            sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    print(f"[*] Capturing inbound TCP SYN on {args.dev} (closed ports included). "
          f"Threshold: {THRESHOLD_UNIQUE_PORTS} unique ports / {WINDOW_SEC}s, "
          f"SNMP={'on' if ENABLE_SNMP else 'off'}")

    while True:
        pkt = rsock.recv(65535)
        parsed = parse_ipv4_tcp(pkt)
        if not parsed:
            continue
        saddr, daddr, sport, dport, flags = parsed

        src_str = ntoa(saddr)
        if VERBOSE:
            print(f"[in] {src_str} -> {ntoa(daddr)}:{dport} SYN")

        bucket = now_bucket()
        last_bucket, ports = state.get(saddr, (bucket, set()))
        if last_bucket != bucket:
            ports = set()
            last_bucket = bucket
        ports.add(dport)
        state[saddr] = (last_bucket, ports)

        if len(ports) == THRESHOLD_UNIQUE_PORTS:
            # per-SRC 쿨다운 적용
            now = time.time()
            if now - last_trap_ts.get(src_str, 0) >= TRAP_COOLDOWN_PER_SRC_SEC:
                print(f"[*] ALERT(Inbound Scan Attempt): SRC={src_str}, "
                      f"unique dst-ports in {WINDOW_SEC}s >= {THRESHOLD_UNIQUE_PORTS}")
                send_trap(src_str, len(ports), WINDOW_SEC)
                last_trap_ts[src_str] = now
            else:
                if VERBOSE:
                    print(f"[i] Trap suppressed by cooldown for {src_str}")

if __name__ == "__main__":
    main()
