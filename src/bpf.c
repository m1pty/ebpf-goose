// SPDX-License-Identifier: GPL-2.0+
#define BPF_LICENSE GPL

#include "bpf.h"
#include <uapi/linux/ptrace.h>
#include <uapi/asm-generic/fcntl.h>

#ifdef noinline
#undef noinline
#endif

struct alias_key {
    u32 tgid;
    u64 old_hash;
};

struct alias_value {
    char newname[FILENAME_SIZE];
};
BPF_HASH(path_aliases, struct alias_key, struct alias_value, 16384);

BPF_ARRAY(config, config_t, 1);
BPF_ARRAY(patterns, event_pattern_t, MAX_PATTERNS);

struct submit_scratch {
    char path[FILENAME_SIZE];
    pidstat_t updated;
    event_flags_t flags;
};

struct stat_init_scratch {
    pidstat_t zero;
};

struct rename_scratch {
    pidstat_t base;
    pidstat_t updated;
    event_flags_t flags;
    struct alias_key akey;
    struct alias_value aval;
};

BPF_PERCPU_ARRAY(submit_scratch_map, struct submit_scratch, 1);
BPF_PERCPU_ARRAY(stat_init_scratch_map, struct stat_init_scratch, 1);
BPF_PERCPU_ARRAY(rename_scratch_map, struct rename_scratch, 1);

struct file_stat_key {
    u32 tgid;
    u64 path_hash;
};
BPF_HASH(filestats, struct file_stat_key, pidstat_t, 32768);
BPF_RINGBUF_OUTPUT(events, 1 << 8);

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

// helpers
static __always_inline u64 hash_path_buf(const char buf[FILENAME_SIZE]) {
    u64 h = 14695981039346656037ULL;

#pragma clang loop unroll(disable)
    for (u32 i = 0; i < (u32)FILENAME_SIZE; i++) {
        unsigned char c = buf[i];
        if (c == 0) break;
        h ^= (u64)c;
        h *= 1099511628211ULL;
    }

    return h ? h : 1;
}

static __always_inline void normalize_path_buf(
    const char in[FILENAME_SIZE],
    char out[FILENAME_SIZE]
) {
    __builtin_memset(out, 0, FILENAME_SIZE);

    u32 src = 0;

    if (in[0] == '/' && in[1] == '/') {
        src = 1;
    }

#pragma clang loop unroll(disable)
    for (u32 i = 0; i < (u32)FILENAME_SIZE - 1; i++) {
        char c = in[src + i];
        out[i] = c;
        if (c == 0) {
            break;
        }
    }
}

static __always_inline void normalize_path_inplace(char path[FILENAME_SIZE])
{
    if (path[0] == '/' && path[1] == '/') {
#pragma clang loop unroll(disable)
        for (u32 i = 0; i < (u32)FILENAME_SIZE - 1; i++) {
            path[i] = path[i + 1];
            if (path[i] == 0) {
                break;
            }
        }
        path[FILENAME_SIZE - 1] = 0;
    }
}

static __always_inline void resolve_path_alias_inplace(
    u32 tgid,
    char path[FILENAME_SIZE]
) {
    struct alias_key akey = {};
    akey.tgid = tgid;
    akey.old_hash = hash_path_buf(path);

    struct alias_value *aval = path_aliases.lookup(&akey);
    if (aval) {
        __builtin_memcpy(path, aval->newname, FILENAME_SIZE);

        struct alias_key akey2 = {};
        akey2.tgid = tgid;
        akey2.old_hash = hash_path_buf(path);

        struct alias_value *aval2 = path_aliases.lookup(&akey2);
        if (aval2) {
            __builtin_memcpy(path, aval2->newname, FILENAME_SIZE);
        }
    }
}

static __always_inline config_t *get_config() {
    int zero = 0;
    return config.lookup(&zero);
}

static __always_inline pidstat_t *get_stats(struct file_stat_key *key) {
    int zero_idx = 0;

    struct stat_init_scratch *scratch = stat_init_scratch_map.lookup(&zero_idx);
    if (!scratch) {
        return 0;
    }

    __builtin_memset(&scratch->zero, 0, sizeof(scratch->zero));
    scratch->zero.event_bitmap = BITMAP_INIT;

    return filestats.lookup_or_try_init(key, &scratch->zero);
}


static __always_inline int is_ignored_path_buf(const char buf[FILENAME_SIZE]) {
    if (buf[0] == 0) return 1;
    if (buf[0] != '/') return 0;
    if (buf[1]=='p' && buf[2]=='r' && buf[3]=='o' && buf[4]=='c' && (buf[5]=='/' || buf[5]==0)) return 1;
    if (buf[1]=='s' && buf[2]=='y' && buf[3]=='s' && (buf[4]=='/' || buf[4]==0)) return 1;
    if (buf[1]=='r' && buf[2]=='u' && buf[3]=='n' && (buf[4]=='/' || buf[4]==0)) return 1;
    if (buf[1]=='d' && buf[2]=='e' && buf[3]=='v' && (buf[4]=='/' || buf[4]==0)) return 1;

    return 0;
}

static __always_inline void update_stats(
    config_t *conf,
    event_type_t type,
    const pidstat_t *curr,
    pidstat_t *updated
) {
    __builtin_memcpy(updated, curr, sizeof(*updated));

    time_t now = bpf_ktime_get_ns();
    time_t since = now - curr->last_reset_ts;

    if (conf && curr->last_reset_ts && (since > conf->reset_period_ns)) {
        __builtin_memset(updated->event_counts, 0, sizeof(counts_t) * EVENT_TYPES);
        updated->event_bitmap = BITMAP_INIT;
        updated->events_seen = 0;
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

    updated->events_seen |= (1u << type);

    bitmap_t last_type = curr->event_bitmap & ((1u << BITS_PER_EVENT) - 1u);

    if (last_type != (bitmap_t)type) {
        updated->event_bitmap = (curr->event_bitmap << BITS_PER_EVENT) | (bitmap_t)type;
    }
}


static __always_inline void analyze_stats(config_t *conf, pidstat_t *stats, event_flags_t *flags) {
    __builtin_memset(flags, 0, sizeof(*flags));
    flags->events_seen = stats->events_seen;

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

static __always_inline int submit_event(
    u32 tgid,
    event_type_t type,
    const event_flags_t *flags,
    bitmap_t bitmap_snapshot,
    const char buf[FILENAME_SIZE]
) {
    event_t *event = events.ringbuf_reserve(sizeof(event_t));
    if (!event) {
        return 1;
    }

    event->ts = bpf_ktime_get_ns();
    event->pid = tgid;
    event->type = type;
    event->flags = *flags;
    event->event_bitmap = bitmap_snapshot;

    bpf_get_current_comm(&event->comm, TASK_COMM_LEN);
    __builtin_memcpy(event->filename, buf, FILENAME_SIZE);

    events.ringbuf_submit(event, 0);
    return 0;
}


static __always_inline int update_and_submit_buf(event_type_t type, const char buf[FILENAME_SIZE]) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);

    int zero_idx = 0;
    struct submit_scratch *scratch = submit_scratch_map.lookup(&zero_idx);
    if (!scratch) {
        return 0;
    }

    __builtin_memset(scratch, 0, sizeof(*scratch));
    __builtin_memcpy(scratch->path, buf, FILENAME_SIZE);

    normalize_path_inplace(scratch->path);
    resolve_path_alias_inplace(tgid, scratch->path);

    if (is_ignored_path_buf(scratch->path)) {
        return 0;
    }

    struct file_stat_key stat_key = {};
    stat_key.tgid = tgid;
    stat_key.path_hash = hash_path_buf(scratch->path);

    config_t *conf = get_config();

    pidstat_t *curr = get_stats(&stat_key);
    if (!curr) {
        return 0;
    }

    update_stats(conf, type, curr, &scratch->updated);

    bitmap_t bitmap_snapshot = scratch->updated.event_bitmap;

    analyze_stats(conf, &scratch->updated, &scratch->flags);

    filestats.update(&stat_key, &scratch->updated);

    if (conf && scratch->flags.severity >= conf->min_severity) {
        return submit_event(
            tgid,
            type,
            &scratch->flags,
            bitmap_snapshot,
            scratch->path
        );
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

    int ret = bpf_probe_read_kernel_str(buf, sizeof(buf), kptr);
    if (ret <= 0) return 0;

    return update_and_submit_buf(type, buf);
}

static __always_inline int transfer_filestat_on_rename(
    u32 tgid,
    const char oldname[FILENAME_SIZE],
    const char newname[FILENAME_SIZE],
    config_t *conf,
    event_flags_t *out_flags,
    bitmap_t *out_bitmap
) {
    if (oldname[0] != '/' || newname[0] != '/') {
        return 0;
    }

    if (is_ignored_path_buf(oldname) || is_ignored_path_buf(newname)) {
        return 0;
    }

    int zero_idx = 0;
    struct rename_scratch *scratch = rename_scratch_map.lookup(&zero_idx);
    if (!scratch) {
        return 0;
    }

    __builtin_memset(scratch, 0, sizeof(*scratch));

    struct file_stat_key old_key = {};
    struct file_stat_key new_key = {};

    old_key.tgid = tgid;
    old_key.path_hash = hash_path_buf(oldname);

    new_key.tgid = tgid;
    new_key.path_hash = hash_path_buf(newname);

    pidstat_t *old_stats = filestats.lookup(&old_key);

    if (old_stats) {
        __builtin_memcpy(&scratch->base, old_stats, sizeof(scratch->base));
    } else {
        scratch->base.event_bitmap = BITMAP_INIT;
    }

    update_stats(conf, T_RENAME, &scratch->base, &scratch->updated);

    *out_bitmap = scratch->updated.event_bitmap;

    analyze_stats(conf, &scratch->updated, out_flags);

    filestats.update(&new_key, &scratch->updated);

    scratch->akey.tgid = tgid;
    scratch->akey.old_hash = hash_path_buf(oldname);

    __builtin_memcpy(scratch->aval.newname, newname, FILENAME_SIZE);

    path_aliases.update(&scratch->akey, &scratch->aval);

    if (old_stats) {
        filestats.delete(&old_key);
    }

    return 1;
}

// tracepoints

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
        struct fd_key key = { .tgid = tgid, .fd = (u32)fd };
        fd_paths.update(&key, data);

        event_type_t type = (data->flags & O_CREAT) ? T_CREATE : T_OPEN;
        update_and_submit_buf(type, data->filename);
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
        update_and_submit_buf(type, data->filename);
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

TRACEPOINT_PROBE(syscalls, sys_enter_unlink) {
    return update_and_submit_user(T_DELETE, args->pathname);
}
TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    return update_and_submit_user(T_DELETE, args->pathname);
}

struct rename_data {
    char oldname[FILENAME_SIZE];
    char newname[FILENAME_SIZE];
};

BPF_PERCPU_ARRAY(rename_enter_scratch_map, struct rename_data, 1);


BPF_HASH(enter_rename, u32, struct rename_data, 4096);
BPF_HASH(enter_renameat, u32, struct rename_data, 4096);
BPF_HASH(enter_renameat2, u32, struct rename_data, 4096);

TRACEPOINT_PROBE(syscalls, sys_enter_rename) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);

    int zero_idx = 0;
    struct rename_data *data = rename_enter_scratch_map.lookup(&zero_idx);
    if (!data) {
        return 0;
    }

    __builtin_memset(data, 0, sizeof(*data));

    int r1 = bpf_probe_read_user_str(
        data->oldname,
        sizeof(data->oldname),
        args->oldname
    );

    int r2 = bpf_probe_read_user_str(
        data->newname,
        sizeof(data->newname),
        args->newname
    );

    if (r1 <= 0 || r2 <= 0) {
        return 0;
    }

    normalize_path_inplace(data->oldname);
    normalize_path_inplace(data->newname);

    enter_rename.update(&tgid, data);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_rename) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    int ret = (int)args->ret;

    struct rename_data *data = enter_rename.lookup(&tgid);
    if (!data) {
        return 0;
    }

    if (ret == 0) {
        config_t *conf = get_config();

        event_flags_t flags = {};
        bitmap_t bitmap_snapshot = BITMAP_INIT;

        int moved = transfer_filestat_on_rename(
            tgid,
            data->oldname,
            data->newname,
            conf,
            &flags,
            &bitmap_snapshot
        );

        if (moved && conf && flags.severity >= conf->min_severity) {
            submit_event(tgid, T_RENAME, &flags, bitmap_snapshot, data->newname);
        }
    }

    enter_rename.delete(&tgid);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_renameat) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);

    int zero_idx = 0;
    struct rename_data *data = rename_enter_scratch_map.lookup(&zero_idx);
    if (!data) {
        return 0;
    }

    __builtin_memset(data, 0, sizeof(*data));

    int r1 = bpf_probe_read_user_str(
        data->oldname,
        sizeof(data->oldname),
        args->oldname
    );

    int r2 = bpf_probe_read_user_str(
        data->newname,
        sizeof(data->newname),
        args->newname
    );

    if (r1 <= 0 || r2 <= 0) {
        return 0;
    }

    normalize_path_inplace(data->oldname);
    normalize_path_inplace(data->newname);

    enter_renameat.update(&tgid, data);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_renameat) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    int ret = (int)args->ret;

    struct rename_data *data = enter_renameat.lookup(&tgid);
    if (!data) {
        return 0;
    }

    if (ret == 0) {
        config_t *conf = get_config();

        event_flags_t flags = {};
        bitmap_t bitmap_snapshot = BITMAP_INIT;

        int moved = transfer_filestat_on_rename(
            tgid,
            data->oldname,
            data->newname,
            conf,
            &flags,
            &bitmap_snapshot
        );

        if (moved && conf && flags.severity >= conf->min_severity) {
            submit_event(tgid, T_RENAME, &flags, bitmap_snapshot, data->newname);
        }
    }

    enter_renameat.delete(&tgid);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_renameat2) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);

    int zero_idx = 0;
    struct rename_data *data = rename_enter_scratch_map.lookup(&zero_idx);
    if (!data) {
        return 0;
    }

    __builtin_memset(data, 0, sizeof(*data));

    int r1 = bpf_probe_read_user_str(
        data->oldname,
        sizeof(data->oldname),
        args->oldname
    );

    int r2 = bpf_probe_read_user_str(
        data->newname,
        sizeof(data->newname),
        args->newname
    );

    if (r1 <= 0 || r2 <= 0) {
        return 0;
    }

    normalize_path_inplace(data->oldname);
    normalize_path_inplace(data->newname);

    enter_renameat2.update(&tgid, data);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_renameat2) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    int ret = (int)args->ret;

    struct rename_data *data = enter_renameat2.lookup(&tgid);
    if (!data) {
        return 0;
    }

    if (ret == 0) {
        config_t *conf = get_config();

        event_flags_t flags = {};
        bitmap_t bitmap_snapshot = BITMAP_INIT;

        int moved = transfer_filestat_on_rename(
            tgid,
            data->oldname,
            data->newname,
            conf,
            &flags,
            &bitmap_snapshot
        );

        if (moved && conf && flags.severity >= conf->min_severity) {
            submit_event(tgid, T_RENAME, &flags, bitmap_snapshot, data->newname);
        }
    }

    enter_renameat2.delete(&tgid);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_chmod) {
    return update_and_submit_user(T_CHMOD, (const char *)args->filename);
}

TRACEPOINT_PROBE(syscalls, sys_enter_fchmodat) {
    return update_and_submit_user(T_CHMOD, (const char *)args->filename);
}

static __always_inline const char *lookup_path_by_fd(u32 tgid, int fd) {
    if (fd < 0) return 0;
    struct fd_key key = { .tgid = tgid, .fd = (u32)fd };
    struct enter_data *data = fd_paths.lookup(&key);
    if (!data) return 0;
    return data->filename;
}

TRACEPOINT_PROBE(syscalls, sys_enter_read) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_READ, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_readv) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_READ, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_preadv) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_READ, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_write) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_WRITE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_pread64) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_READ, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_pwrite64) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_WRITE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_writev) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_WRITE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_pwritev) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_WRITE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_mmap) {
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    const char *p = lookup_path_by_fd(tgid, (int)args->fd);
    if (!p) return 0;
    return update_and_submit_buf(T_MMAP_FILE, p);
}

TRACEPOINT_PROBE(syscalls, sys_enter_getrandom) {
    const char msg[] = "getrandom";
    return update_and_submit_kstr(T_GETRAND, msg);
}

TRACEPOINT_PROBE(syscalls, sys_enter_getdents64) {
    const char msg[] = "sys_getdents64";
    return update_and_submit_kstr(T_SCAN, msg);
}

TRACEPOINT_PROBE(syscalls, sys_enter_newfstatat) {
    return update_and_submit_user(T_SCAN, args->filename);
}

// uprobes
int trace_encrypt1(struct pt_regs *ctx) {
    const char msg[] = "EVP_EncryptInit_ex";
    return update_and_submit_kstr(T_ENCRYPT, msg);
}
int trace_encrypt2(struct pt_regs *ctx) {
    const char msg[] = "EVP_CipherInit_ex";
    return update_and_submit_kstr(T_ENCRYPT, msg);
}
