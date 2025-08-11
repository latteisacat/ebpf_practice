from bcc import BPF
import subprocess

# BPF 소스 로드
with open("file_detect.c") as f:
    bpf_source = f.read()

b = BPF(text=bpf_source)

# tracepoint attach
try:
    b.attach_tracepoint(tp="syscalls:sys_enter_openat",
                        fn_name="tracepoint__syscalls__sys_enter_openat")
except Exception as e:
    print(f"[!] Failed to attach tracepoint: {e}")
    exit(1)

# 이벤트 처리 함수
def on_file_event(cpu, data, size):
    event = b["file_events"].event(data)
    fname = event.fname.decode(errors="ignore").rstrip('\x00')

    if fname == "/etc/shadow":
        msg = f"[*] ALERT: /etc/shadow accessed! (PID: {event.pid}, Proc: {event.comm.decode()}, UID: {event.uid})"
        print(msg)
        subprocess.run([
            "snmptrap", "-v2c", "-c", "public", "172.26.35.4", "",
            "1.3.6.1.4.1.99999.0.1",
            "1.3.6.1.4.1.99999.1.1", "s", msg
        ])
    else:
        print(f"[i] Skipped: {fname} (PID: {event.pid}, Proc: {event.comm.decode()}, UID: {event.uid})")

# 이벤트 버퍼 열기
b["file_events"].open_perf_buffer(on_file_event)

print("[*] Monitoring for /etc/shadow access... (Press Ctrl+C to stop)")

try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\n[!] Detaching BPF program and exiting...")
finally:
    del b
    print("[*] BPF program detached successfully.")


