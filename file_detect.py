#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# BCC(BPF Compiler Collection) 파이썬 바인딩
from bcc import BPF

# --------------------------------------------------------------------
# 1) eBPF C 소스 로드
#    - 같은 디렉토리에 있는 file_detect.c를 읽어들인다.
#    - file_detect.c에는 우리가 정의한 struct file_event_t와
#      TRACEPOINT_PROBE(syscalls, sys_enter_openat)이 포함되어 있음.
#      → 커널 tracepoint에서 filename 인자를 읽어 perf ring buffer로 이벤트를 보냄.
# --------------------------------------------------------------------
with open("file_detect.c") as f:
    bpf_source = f.read()

# --------------------------------------------------------------------
# 2) eBPF 컴파일 & 로드
#    - BCC가 LLVM/Clang을 사용해 C 코드를 컴파일한 뒤, BPF 프로그램을 커널에 로드.
# --------------------------------------------------------------------
b = BPF(text=bpf_source)

# --------------------------------------------------------------------
# 3) tracepoint 붙이기
#    - C에서 TRACEPOINT_PROBE(syscalls, sys_enter_openat)로 정의한 함수는
#      파이썬에서 "tracepoint__syscalls__sys_enter_openat" 이름으로 참조됨.
#    - 일부 환경에서는 자동 attach가 되기도 하지만, 여기서는 명시적으로 attach.
# --------------------------------------------------------------------
try:
    b.attach_tracepoint(tp="syscalls:sys_enter_openat",
                        fn_name="tracepoint__syscalls__sys_enter_openat")
except Exception as e:
    print(f"[!] Failed to attach tracepoint: {e}")
    raise SystemExit(1)

# --------------------------------------------------------------------
# 4) 이벤트 콜백
#    - eBPF 측에서 BPF_PERF_OUTPUT(file_events)로 만든 perf ring buffer(map)에
#      file_events.perf_submit()으로 보낸 struct file_event_t를 수신한다.
#    - b["file_events"].event(data)가 C의 구조체 레이아웃을 그대로 파싱해 준다.
#      즉, event.pid / event.uid / event.comm / event.fname 로 바로 접근 가능.
#    - 여기서는 SNMP 전송을 전부 제거하고, 콘솔에만 출력한다.
# --------------------------------------------------------------------
def on_file_event(cpu, data, size):
    event = b["file_events"].event(data)

    # C의 char 배열을 안전하게 문자열로 변환
    comm  = event.comm.decode(errors="ignore")
    fname = event.fname.decode(errors="ignore").rstrip("\x00")

    # 감시 대상: /etc/shadow 접근 감지
    if fname == "/etc/shadow":
        print(f"[*] ALERT: /etc/shadow accessed! "
              f"(PID: {event.pid}, Proc: {comm}, UID: {event.uid})")
    else:
        # 참고용 로그(필요 없으면 지워도 됨)
        print(f"[i] Skipped: {fname} "
              f"(PID: {event.pid}, Proc: {comm}, UID: {event.uid})")

# --------------------------------------------------------------------
# 5) perf 버퍼 오픈 + 폴링 루프
#    - open_perf_buffer(콜백)으로 등록하면,
#      perf_buffer_poll()이 커널에서 들어오는 이벤트를 블로킹으로 읽어 콜백을 호출한다.
#    - 이 루프를 돌려야 프로그램이 계속 살아있으며 실시간 처리 가능.
# --------------------------------------------------------------------
b["file_events"].open_perf_buffer(on_file_event)

print("[*] Monitoring for /etc/shadow access... (Press Ctrl+C to stop)")
try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\n[!] Detaching BPF program and exiting...")
finally:
    # del b 호출 시 BCC가 tracepoint detach 및 맵 정리를 수행
    del b
    print("[*] BPF program detached successfully.")
