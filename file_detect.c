#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

/*
 * 사용자 공간으로 보낼 "우리만의" 이벤트 구조체.
 *  - 커널이 제공하는 struct가 아님! 우리가 정의한 페이로드 포맷임.
 *  - perf ring buffer(map)를 통해 user space로 그대로 전달됨.
 */
struct file_event_t {
    u32 pid;                  // 주의: bpf_get_current_pid_tgid() >> 32 로 채우면 'tgid'(프로세스 ID)
                              //       (아래 주석 참고)
    u32 uid;                  // 호출 주체의 UID. bpf_get_current_uid_gid()의 하위 32비트를 사용
    char comm[TASK_COMM_LEN]; // 현재 태스크의 comm(커맨드명). 최대 16바이트(널 포함)
    char fname[256];          // openat 인자로 넘어온 파일 경로(유저 메모리에서 읽음)
};

/*
BCC 매크로: perf ring buffer map을 하나 만든다.
- 이름: file_events
- eBPF에서 perf_submit()으로 이 버퍼에 이벤트를 밀어 넣고,
- 사용자 공간(Python BCC)이 open_perf_buffer()로 받아 처리한다.
 */
BPF_PERF_OUTPUT(file_events);

/*
 * TRACEPOINT_PROBE(syscalls, sys_enter_openat)
 *
 * - sys_enter_openat 트레이스포인트에 붙는 eBPF 함수.
 * - 여기서의 'args'는 BCC가 "자동 생성"한 구조체 포인터로,
 *   해당 tracepoint의 필드(dfd, filename, flags, mode 등)를
 *   'args->필드명' 형태로 접근할 수 있게 해준다.
 *
 *   ※ 이 구조체의 정확한 모양은 커널이 노출하는 tracepoint 'format'에서 파생된다.
 *      /sys/kernel/debug/tracing/events/syscalls/sys_enter_openat/format 참고 (아래 설명)
 */
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    // eBPF 스택에 우리 이벤트 레코드 하나를 올린다(크기 ~280B로 512B 스택 제한 안 넘음)
    struct file_event_t evt = {};

    /*
     * 현재 태스크의 pid/tgid, uid/gid, comm을 eBPF helper로 얻는다.
     *
     * bpf_get_current_pid_tgid():
     *   - 64비트 반환값: 상위 32비트 = tgid(프로세스 ID), 하위 32비트 = pid(스레드 ID)
     *   - 예제에서는 'pid' 필드에 tgid를 담는다(>> 32).
     *     만약 스레드 ID(tid)가 필요하면 (u32)캐스팅으로 하위 32비트를 쓰면 된다.
     */
    evt.pid = bpf_get_current_pid_tgid() >> 32;

    /*
     * bpf_get_current_uid_gid():
     *   - 64비트 반환값: 하위 32비트 = UID, 상위 32비트 = GID
     *   - evt.uid가 u32이므로 하위 32비트(UID)만 자동 저장됨.
     */
    evt.uid = bpf_get_current_uid_gid();

    /*
     * 현재 태스크의 comm(프로세스 이름)을 evt.comm에 복사.
     * - 항상 널 종료를 보장함.
     */
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    /*
     * openat 인자로 넘어온 'filename'(유저 공간 포인터)을 안전하게 읽는다.
     * - bpf_probe_read_user_str(): 유저 메모리에서 NUL-terminated 문자열을 읽어옴.
     * - 최대 길이만큼 복사하고, 널 종료를 보장.
     * - 실패 시 음수 반환이지만 여기선 단순히 시도만 하고 넘어감.
     *
     *  주의: 이 'args->filename' 필드는 "tracepoint 구조체"에 있는 필드명이다.
     *       (kprobe였다면 레지스터에서 직접 인자를 꺼내야 함)
     */
    bpf_probe_read_user_str(&evt.fname, sizeof(evt.fname), args->filename);

    /*
     * 수집한 이벤트를 perf ring buffer로 전송.
     * - 첫 번째 인자 'args'는 perf_submit의 ctx로 그냥 넘겨도 됨(BCC 관례).
     * - 사용자 공간에서 b["file_events"].open_perf_buffer(...)로 수신.
     */
    file_events.perf_submit(args, &evt, sizeof(evt));
    return 0;
}