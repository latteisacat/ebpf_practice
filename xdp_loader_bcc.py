# xdp_loader_bcc.py
#!/usr/bin/env python3
import time
import argparse
import sys
from libbpf import BPF

# 스크립트 실행 시 인자로 네트워크 장치 이름을 받습니다.
parser = argparse.ArgumentParser(description="Load pre-compiled XDP program using libbpf-python")
parser.add_argument("-i", "--interface", required=True, help="Network interface to attach XDP program")
args = parser.parse_args()

device = args.interface
obj_file = "xdp_ip_changer_kern.o"

# 1. 미리 컴파일된 eBPF 오브젝트 파일을 엽니다.
bpf = BPF(obj_path=obj_file)

# 2. 오브젝트 파일에서 프로그램을 가져옵니다.
# 'xdp_ip_changer'는 C 코드의 SEC("xdp")에 정의된 함수 이름입니다.
prog = bpf.progs.xdp_ip_changer

print(f"[*] Attaching XDP program from {obj_file} to device {device}...")

try:
    # 3. 프로그램을 네트워크 장치에 연결(attach)합니다.
    # libbpf.XDP.flags.SKB_MODE 와 같은 플래그도 설정 가능합니다.
    hook = prog.attach_xdp(device)
    print(f"[*] Successfully attached with link ID: {hook.link.id}!")
    print("[*] Press Ctrl+C to detach the program and exit.")

    while True:
        time.sleep(1)

except KeyboardInterrupt:
    print(f"\n[*] Detaching XDP program from {device}...")
except Exception as e:
    print(f"Error: {e}", file=sys.stderr)
finally:
    # 4. Ctrl+C를 누르면 프로그램을 장치에서 분리(detach)하고 종료합니다.
    if 'hook' in locals() and hook:
      hook.detach()
    print("[*] Program detached. Exiting.")
