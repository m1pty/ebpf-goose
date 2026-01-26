// SPDX-License-Identifier: GPL-2.0+
#define BPF_LICENSE GPL

#include "bpf.h"
#include <uapi/linux/ptrace.h>
#include <uapi/asm-generic/fcntl.h>

/*
 * FIX (compile):
 * Kernel headers define macro `noinline` as __attribute__((__noinline__)),
 * but clang -target bpf (в вашем окружении) не понимает __noinline__ и падает.
 * Поэтому мы обязаны отключить kernel macro noinline перед использованием атрибута.
 *
 * Источник ошибки: expanded from macro 'noinline' -> __attribute__((__noinline__)) -> undeclared identifier '__noinline__'
 */
#ifdef noinline
#undef noinline
#endif

/*
 * ВАЖНО:
 * Мы НЕ используем BPF_NOINLINE на функциях, которые вызываются из tracepoints,
 * потому что в вашей связке BCC/LLVM это приводит к BPF-to-BPF calls и далее
 * к ошибке загрузки "unknown opcode 00" / "Invalid argument".
 *
 * При этом, чтобы не вернуться к verifier state explosion, мы оставляем
 * запрет unroll циклов через `#pragma clang loop unroll(disable)`.
 */

BPF_ARRAY(config, config_t, 1);
BPF_ARRAY(patterns, event_pattern_t, MAX_PATTERNS);
BPF_HASH(pidstats, u32 /* tgid */, pidstat_t, 1024);
BPF_RINGBUF_OUTPUT(events, 1 << 4);

// fd->path
struct enter_data {
    char filename[FILENAME_SIZE];
    u32 flags;
};
BPF_HASH(enter_open,   u32, struct enter_data, 4096);
BPF_HASH(enter_openat, u32, struct enter_data, 4096);

struct fd_key {
    u32 tgid;
    u32 fd;
};
BPF_HASH(fd_paths, struct fd_key, struct enter_data, 16384);

// --- helpers ---
static __always_inline config_t *get_config() {
    int zero = 0;
    return config.lookup(&zero);
}

static __always_inline pidstat_t *get_stats(u32 *tgid) {
    pidstat_t zero;
    __builtin_memset(&zero, 0, sizeof(zero));
    zero.event_bitmap = BITMAP_INIT;
    return pidstats.lookup_or_try_init(tgid, &zero);
}

// filter on a *kernel/stack* string buffer (safe)
static __always_inline int is_ignored_path_buf(const char buf[FILENAME_SIZE]) {
    if (buf[0] == 0) return 1;
    if (buf[0] != '/') return 0;

    // "/proc"
    if (buf[1]=='p' && buf[2]=='r' && buf[3]=='o' && buf[4]=='c' && (buf[5]=='/' || buf[5]==0))
        return 1;
    // "/sys"
    if (buf[1]=='s' && buf[2]=='y' && buf[3]=='s' && (buf[4]=='/' || buf[4]==0))
        return 1;
    // "/run"
    if (buf[1]=='r' && buf[2]=='u' && buf[3]=='n' && (buf[4]=='/' || buf[4]==0))
        return 1;
    // "/dev"
    if (buf[1]=='d' && buf[2]=='e' && buf[3]=='v' && (buf[4]=='/' || buf[4]==0))
        return 1;

    return 0;
}

// ebpf-angel update_stats (10 events)
static __always_inline void update_stats(config_t *conf, event_type_t type,
                                         const pidstat_t *curr, pidstat_t *updated) {
    __builtin_memcpy(updated, curr, sizeof(*updated));

    time_t now = bpf_ktime_get_ns();
    time_t since = now - curr->last_reset_ts;

    if (conf && curr->last_reset_ts && (since > conf->reset_period_ns)) {
        __builtin_memset(updated->event_counts, 0, sizeof(counts_t) * EVENT_TYPES);
        updated->last_reset_ts = now;
    } else if (curr->last_reset_ts == 0) {
        updated->last_reset_ts = now;
    }

    switch (type) {
        case T_OPEN:      updated->event_counts[T_OPEN]++;      break;
        case T_CREATE:    updated->event_counts[T_CREATE]++;    break;
        case T_DELETE:    updated->event_counts[T_DELETE]++;    break;
        case T_READ:      updated->event_counts[T_READ]++;      break;
        case T_WRITE:     updated->event_counts[T_WRITE]++;     break;
        case T_RENAME:    updated->event_counts[T_RENAME]++;    break;
        case T_MMAP_FILE: updated->event_counts[T_MMAP_FILE]++; break;
        case T_CHMOD:     updated->event_counts[T_CHMOD]++;     break;
        case T_ENCRYPT:   updated->event_counts[T_ENCRYPT]++;   break;
        case T_GETRAND:   updated->event_counts[T_GETRAND]++;   break;
        case T_LSEEK:     updated->event_counts[T_LSEEK]++;     break;
        case T_SCAN:      updated->event_counts[T_SCAN]++;      break;
        default: break;
    }

    updated->event_bitmap = (curr->event_bitmap << BITS_PER_EVENT) | (bitmap_t)type;
}

/*
 * FIX (verifier):
 * Запрещаем unroll обоих циклов, чтобы не возвращаться к verifier state explosion
 * вида "processed 1000001 insns (limit 1000000)" на цикле MAX_PATTERNS + patterns.lookup.
 *
 * Дополнительно: ключ для patterns.lookup используем u32, чтобы не плодить преобразования типов.
 */
static __always_inline void analyze_stats(config_t *conf, pidstat_t *stats, event_flags_t *flags) {
    __builtin_memset(flags, 0, sizeof(*flags));

#pragma clang loop unroll(disable)
    for (u32 i = 0; i < (u32)EVENT_TYPES; i++) {
        if (conf && stats->event_counts[i] >= conf->thresholds[i]) {
            flags->thresholds_crossed |= (1u << i);
            flags->severity = S_MINOR;
        }
    }

#pragma clang loop unroll(disable)
    for (u32 i = 0; i < (u32)MAX_PATTERNS; i++) {
        u32 k = i;
        event_pattern_t *pat = patterns.lookup(&k);
        if (pat && pat->bitmask) {
            if ((stats->event_bitmap & pat->bitmask) == pat->bitmap) {
                flags->pattern_id = (u32)i + 1;
                flags->severity = S_MAJOR;
                stats->pattern_counts++;
                stats->event_bitmap = BITMAP_INIT;
                break;
            }
        }
    }
}

static __always_inline int submit_event(u32 tgid, event_type_t type,
                                        event_flags_t flags,
                                        const char buf[FILENAME_SIZE]) {
    event_t *event = events.ringbuf_reserve(sizeof(event_t));
    if (!event) return 1;

    event->ts = bpf_ktime_get_ns();
    event->pid = tgid;
    event->type = type;
    event->flags = flags;

    bpf_get_current_comm(&event->comm, TASK_COMM_LEN);
    __builtin_memcpy(event->filename, buf, FILENAME_SIZE);

    events.ringbuf_submit(event, 0);
    return 0;
}

// Core: consumes *already safe* filename buffer (stack/kernel), applies ebpf-angel logic.
// NOTE: оставляем inline, чтобы избежать BPF-to-BPF calls (в вашей связке они ломаются "unknown opcode 00").
static __always_inline int update_and_submit_buf(event_type_t type, const char buf[FILENAME_SIZE]) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);

    if (is_ignored_path_buf(buf)) {
        return 0;
    }

    config_t *conf = get_config();
    pidstat_t *curr = get_stats(&tgid);
    if (!curr) return 0;

    pidstat_t updated;
    update_stats(conf, type, curr, &updated);

    event_flags_t flags;
    analyze_stats(conf, &updated, &flags);

    pidstats.update(&tgid, &updated);

    if (conf && flags.severity >= conf->min_severity) {
        return submit_event(tgid, type, flags, buf);
    }
    return 0;
}

// wrapper: user pointer -> stack buffer -> core
static __always_inline int update_and_submit_user(event_type_t type, const char *user_ptr) {
    char buf[FILENAME_SIZE];
    __builtin_memset(buf, 0, sizeof(buf));
    if (!user_ptr) return 0;

    int ret = bpf_probe_read_user_str(buf, sizeof(buf), user_ptr);
    if (ret <= 0) return 0;

    return update_and_submit_buf(type, buf);
}

// wrapper: kernel/stack pointer string -> stack buffer -> core
static __always_inline int update_and_submit_kstr(event_type_t type, const char *kptr) {
    char buf[FILENAME_SIZE];
    __builtin_memset(buf, 0, sizeof(buf));
    if (!kptr) return 0;

    // If kptr is actually user ptr this will fail, but we only use this for safe sources.
    int ret = bpf_probe_read_kernel_str(buf, sizeof(buf), kptr);
    if (ret <= 0) return 0;

    return update_and_submit_buf(type, buf);
}

// --- tracepoints ---
// open/openat enter/exit to bind fd->path

TRACEPOINT_PROBE(syscalls, sys_enter_open) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    struct enter_data data = {};
    bpf_probe_read_user_str(data.filename, sizeof(data.filename), args->filename);
    data.flags = (u32)args->flags;
    enter_open.update(&tgid, &data);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_open) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    int fd = (int)args->ret;

    struct enter_data *data = enter_open.lookup(&tgid);
    if (!data) return 0;

    if (fd >= 0) {
        // store fd->path (kernel map memory)
        struct fd_key key = { .tgid = tgid, .fd = (u32)fd };
        fd_paths.update(&key, data);

        event_type_t type = (data->flags & O_CREAT) ? T_CREATE : T_OPEN;
        // data->filename lives in map value => kernel memory => use kstr
        update_and_submit_kstr(type, data->filename);
    }

    enter_open.delete(&tgid);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    struct enter_data data = {};
    bpf_probe_read_user_str(data.filename, sizeof(data.filename), args->filename);
    data.flags = (u32)args->flags;
    enter_openat.update(&tgid, &data);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    int fd = (int)args->ret;

    struct enter_data *data = enter_openat.lookup(&tgid);
    if (!data) return 0;

    if (fd >= 0) {
        struct fd_key key = { .tgid = tgid, .fd = (u32)fd };
        fd_paths.update(&key, data);

        event_type_t type = (data->flags & O_CREAT) ? T_CREATE : T_OPEN;
        update_and_submit_kstr(type, data->filename);
    }

    enter_openat.delete(&tgid);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_close) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    int fd = (int)args->fd;
    if (fd >= 0) {
        struct fd_key key = { .tgid = tgid, .fd = (u32)fd };
        fd_paths.delete(&key);
    }
    return 0;
}

// pathname-available syscalls: use user wrapper
TRACEPOINT_PROBE(syscalls, sys_enter_unlink) {
    return update_and_submit_user(T_DELETE, args->pathname);
}
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    return update_and_submit_user(T_DELETE, args->pathname);
}

TRACEPOINT_PROBE(syscalls, sys_enter_renameat2) {
    return update_and_submit_user(T_RENAME, args->newname);
}

TRACEPOINT_PROBE(syscalls, sys_enter_chmod) {
    // args->filename — user pointer
    return update_and_submit_user(T_CHMOD, (const char *)args->filename);
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat) {
    // args->filename — user pointer
    return update_and_submit_user(T_CHMOD, (const char *)args->filename);
}

// fd-based: lookup path in map (kernel memory) then kstr wrapper
static __always_inline const char *lookup_path_by_fd(u32 tgid, int fd) {
    if (fd < 0) return 0;
    struct fd_key key = { .tgid = tgid, .fd = (u32)fd };
    struct enter_data *data = fd_paths.lookup(&key);
    if (!data) return 0;
    return data->filename; // kernel pointer into map value
}

TRACEPOINT_PROBE(syscalls, sys_enter_read) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_kstr(T_READ, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_write) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_kstr(T_WRITE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_mmap) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_kstr(T_MMAP_FILE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_getrandom) {
    const char msg[] = "getrandom";
    return update_and_submit_kstr(T_GETRAND, msg);
}

// TRACEPOINT_PROBE(syscalls, sys_enter_lseek) {
//     u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
//     const char *p = lookup_path_by_fd(tgid, (int)args->fd);
//     if (!p) return 0;
//     return update_and_submit_kstr(T_LSEEK, p);
// }

TRACEPOINT_PROBE(syscalls, sys_enter_getdents64) {
    const char msg[] = "sys_getdents64";
    return update_and_submit_kstr(T_SCAN, msg);
}


// uprobes: safe stack const -> kstr wrapper
int trace_encrypt1(struct pt_regs *ctx) {
    const char msg[] = "EVP_EncryptInit_ex";
    return update_and_submit_kstr(T_ENCRYPT, msg);
}
int trace_encrypt2(struct pt_regs *ctx) {
    const char msg[] = "EVP_CipherInit_ex";
    return update_and_submit_kstr(T_ENCRYPT, msg);
}
