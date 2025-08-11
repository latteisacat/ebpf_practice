#!/usr/bin/env python3
from bcc import BPF
import time, subprocess, signal, sys

THRESHOLD = 5
b = None

SNMP_ENABLE = True
SNMP_MGR = "172.26.35.4"
SNMP_COMM = "public"
TRAP_OID   = "1.3.6.1.4.1.99999.0.3"
MSG_OID    = "1.3.6.1.4.1.99999.1.3"

count = 0
last_sec = 0

def send_trap(msg: str):
    if not SNMP_ENABLE:
        return
    subprocess.run([
        "snmptrap", "-v2c", "-c", SNMP_COMM, SNMP_MGR, "",
        TRAP_OID,
        MSG_OID, "s", msg
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

def on_exec(cpu, data, size):
    global count, last_sec
    evt = b["exec_events"].event(data)
    comm = evt.comm.decode(errors="ignore")
    file = evt.filename.decode(errors="ignore")
    a0 = evt.arg0.decode(errors="ignore")
    a1 = evt.arg1.decode(errors="ignore")
    a2 = evt.arg2.decode(errors="ignore")
    a3 = evt.arg3.decode(errors="ignore")

    argv_str = " ".join([x for x in (a0,a1,a2,a3) if x])
    print(f"[exec] pid={evt.pid} uid={evt.uid} comm={comm} file={file} argv='{argv_str}'")

    now = int(time.time())
    if now != last_sec:
        count = 0
        last_sec = now
    count += 1

    if count == THRESHOLD:
        msg = (f"ALERT: execve rate >= {THRESHOLD}/s "
               f"(pid {evt.pid}, comm {comm}, file {file}, argv '{argv_str[:160]}')")
        print("[*] Trap =>", msg)
        send_trap(msg)

def cleanup(*_):
    print("\n[!] Detaching BPF and exiting...")
    try:
        del b
    finally:
        sys.exit(0)

if __name__ == "__main__":
    with open("execve_detect.c") as f:
        src = f.read()
    b = BPF(text=src)

    try:
        b.attach_tracepoint(tp="syscalls:sys_enter_execve",
                            fn_name="tracepoint__syscalls__sys_enter_execve")
    except Exception:
        pass

    b["exec_events"].open_perf_buffer(on_exec)
    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    print("[*] Monitoring execve (filename + first 4 args). Ctrl+C to stop.")
    while True:
        b.perf_buffer_poll()
