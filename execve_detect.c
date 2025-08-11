// execve_detect.c
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/limits.h>

struct exec_event_t {
    u32 pid;
    u32 uid;
    char comm[TASK_COMM_LEN];  // 16
    char filename[256];        // 실행 경로
    char arg0[64];             // argv[0]
    char arg1[64];             // argv[1]
    char arg2[64];             // argv[2]
    char arg3[64];             // argv[3]
};

BPF_PERF_OUTPUT(exec_events);
// 큰 구조체는 스택 대신 per-CPU 배열 슬롯 사용 (동시성 OK)
BPF_PERCPU_ARRAY(scratch, struct exec_event_t, 1);

TRACEPOINT_PROBE(syscalls, sys_enter_execve)
{
    u32 zero = 0;
    struct exec_event_t *evt = scratch.lookup(&zero);
    if (!evt) return 0;

    // 전체 초기화(널 종료 보장)
    __builtin_memset(evt, 0, sizeof(*evt));

    evt->pid = bpf_get_current_pid_tgid() >> 32;
    evt->uid = (u32)(bpf_get_current_uid_gid() & 0xffffffff);
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));

    // 실행 파일 경로
    bpf_probe_read_user_str(&evt->filename, sizeof(evt->filename), args->filename);

    // argv 포인터 배열
    const char * __user *argv = (const char * __user *)args->argv;

    // 각 인자를 정해진 고정 버퍼에 복사 (동적 오프셋/길이 연산 없음)
    const char *p = NULL;

    // arg0
    bpf_probe_read_user(&p, sizeof(p), &argv[0]);
    if (p) bpf_probe_read_user_str(&evt->arg0, sizeof(evt->arg0), p);

    // arg1
    p = NULL;
    bpf_probe_read_user(&p, sizeof(p), &argv[1]);
    if (p) bpf_probe_read_user_str(&evt->arg1, sizeof(evt->arg1), p);

    // arg2
    p = NULL;
    bpf_probe_read_user(&p, sizeof(p), &argv[2]);
    if (p) bpf_probe_read_user_str(&evt->arg2, sizeof(evt->arg2), p);

    // arg3
    p = NULL;
    bpf_probe_read_user(&p, sizeof(p), &argv[3]);
    if (p) bpf_probe_read_user_str(&evt->arg3, sizeof(evt->arg3), p);

    exec_events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}
