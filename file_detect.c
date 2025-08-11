#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct file_event_t {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char fname[256];
};

BPF_PERF_OUTPUT(file_events);

// tracepoint 기반: args는 struct trace_event_raw_sys_enter 형식
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct file_event_t evt = {};

    evt.pid = bpf_get_current_pid_tgid() >> 32;
    evt.uid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));
    bpf_probe_read_user_str(&evt.fname, sizeof(evt.fname), args->filename);

    file_events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}
