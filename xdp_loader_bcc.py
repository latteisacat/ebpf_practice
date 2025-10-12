# =====================================================================================
# xdp_loader_libbpf.py
#
# 기능: C언어로 작성되고 미리 컴파일된 eBPF 오브젝트 파일(xdp_ip_changer_kern.o)을
# 커널에 로드하고, 사용자가 지정한 네트워크 인터페이스의 XDP hook에 연결(attach)합니다.
# 환경: 이 스크립트는 'libbpf-python' 라이브러리를 사용합니다.
#
# 실행 전 필요사항:
# 1. pip install libbpf
# 2. clang -g -O2 -target bpf -c xdp_ip_changer_kern.c -o xdp_ip_changer_kern.o
# =====================================================================================

# 'usr/bin/env python3'는 이 스크립트를 파이썬3로 실행하라고 시스템에 알려주는 관례입니다.
#!/usr/bin/env python3

# =====================================================================================
# 1. 모듈 임포트 (Module Imports)
# =====================================================================================
import time         # 스크립트가 종료되지 않고 계속 실행되도록 `time.sleep()`을 사용하기 위함
import argparse     # `-i eth0`와 같은 커맨드 라인 인자를 쉽게 파싱하기 위함
import sys          # 오류 메시지를 표준 에러(stderr)로 출력하기 위함
from libbpf import BPF # eBPF 오브젝트 파일을 로드하고 관리하는 핵심 라이브러리

# =====================================================================================
# 2. 커맨드 라인 인자 파싱 (Command-line Argument Parsing)
# =====================================================================================
# 사용자가 스크립트를 실행할 때 어떤 네트워크 장치에 eBPF 프로그램을 적용할지
# 정보를 받아야 합니다. argparse는 이 과정을 매우 편리하게 만들어줍니다.
#
# [가이드라인] 파이썬에서 커맨드 라인 인자를 다루는 표준 방법입니다.
# Source: Python 공식 문서 - https://docs.python.org/3/library/argparse.html
parser = argparse.ArgumentParser(description="eBPF XDP 프로그램을 로드하여 IP를 변경합니다.")
parser.add_argument("-i", "--interface", required=True, help="XDP 프로그램을 연결할 네트워크 인터페이스 이름 (예: eth0)")
args = parser.parse_args()


# =====================================================================================
# 3. 변수 설정 (Variable Setup)
# =====================================================================================
device = args.interface               # 사용자가 입력한 인터페이스 이름을 변수에 저장
obj_file = "xdp_ip_changer_kern.o" # 로드할 eBPF 오브젝트 파일의 경로


# =====================================================================================
# 4. eBPF 프로그램 로드 및 연결 (BPF Program Load & Attach)
# =====================================================================================
# 이 try-except-finally 블록은 스크립트가 중간에 중단되더라도(예: Ctrl+C)
# 항상 뒷정리(detach)를 하도록 보장하는 안정적인 구조입니다.

try:
    # --- 4.1. 오브젝트 파일 열기 ---
    # BPF 클래스를 사용하여 미리 컴파일된 eBPF 오브젝트 파일을 엽니다.
    # 이 시점에서 libbpf가 파일 내용을 읽고 BPF 맵, 프로그램 등을 파싱합니다.
    # [가이드라인] libbpf-python 라이브러리의 핵심 기능입니다.
    # Source: libbpf-python GitHub - https://github.com/libbpf/libbpf-python
    bpf = BPF(obj_path=obj_file)

    # --- 4.2. 특정 프로그램 가져오기 ---
    # 오브젝트 파일 안에는 여러 eBPF 프로그램이 있을 수 있습니다.
    # C 코드의 함수 이름('xdp_ip_changer')을 사용하여 우리가 필요로 하는 프로그램을 특정합니다.
    prog = bpf.progs.xdp_ip_changer

    print(f"[*] 컴파일된 프로그램({obj_file})을 장치({device})에 연결합니다...")

    # --- 4.3. XDP hook에 연결 (Attach) ---
    # 가져온 프로그램을 실제 네트워크 장치의 XDP hook에 '연결'합니다.
    # 이 함수가 성공적으로 실행되면, 이때부터 해당 장치로 들어오는 모든 패킷이
    # 우리의 eBPF 프로그램(xdp_ip_changer)을 거치게 됩니다.
    # `hook` 객체는 이 연결 자체를 나타내며, 나중에 연결을 끊을 때 사용됩니다.
    hook = prog.attach_xdp(device)

    print(f"[*] 성공적으로 연결되었습니다! (Link ID: {hook.link.id})")
    print("[*] 프로그램을 종료하고 분리하려면 Ctrl+C를 누르세요.")

    # --- 4.4. 대기 루프 ---
    # 파이썬 스크립트가 종료되면 eBPF 프로그램도 자동으로 인터페이스에서 분리됩니다.
    # 따라서 eBPF 프로그램이 계속 실행되도록 스크립트를 무한 루프로 대기시킵니다.
    while True:
        time.sleep(1)

# =====================================================================================
# 5. 예외 처리 및 뒷정리 (Exception Handling & Cleanup)
# =====================================================================================
# [가이드라인] 파이썬의 예외 처리(try...except)는 안정적인 프로그램을 만들기 위한 필수 요소입니다.
# Source: Python 공식 문서 - https://docs.python.org/3/tutorial/errors.html
except KeyboardInterrupt:
    # 사용자가 Ctrl+C를 눌렀을 때 실행되는 블록입니다.
    print(f"\n[*] 장치({device})에서 XDP 프로그램을 분리합니다...")
except Exception as e:
    # 그 외 다른 예상치 못한 오류가 발생했을 때 실행됩니다.
    print(f"오류 발생: {e}", file=sys.stderr)
finally:
    # `finally` 블록은 try문이 성공하든, 예외가 발생하든 **항상** 실행됩니다.
    # 따라서 프로그램 연결을 해제하는 정리 작업에 가장 적합한 위치입니다.

    # `hook` 변수가 성공적으로 생성되었는지 확인한 후에만 detach()를 호출합니다.
    # (만약 attach 단계 이전에 오류가 나면 'hook' 변수가 없기 때문입니다.)
    if 'hook' in locals() and hook:
      hook.detach()
    print("[*] 프로그램이 분리되었습니다. 종료합니다.")
