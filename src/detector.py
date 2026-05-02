#!/usr/bin/python3

import os
import sys
import time
import math
import ctypes
import csv
import json
import signal
import argparse
import subprocess
from typing import List, Tuple, Optional
from collections import defaultdict, deque, OrderedDict

from bcc import BPF

from app.utils import (
    parse_args
)

from app.datatype import *
from app.constants import *
from app.decoders import *

_SELF_PID = os.getpid()

def thresholds_match_required(mask: int) -> bool:
    v = int(mask)
    return (v & REQ_THRESH_MASK) == REQ_THRESH_MASK


def event_seen_match_required(mask: int) -> bool:
    v = int(mask)
    return (v & REQ_THRESH_MASK) == REQ_THRESH_MASK


def update_config(b: BPF):
    thresholds = ctypes.c_uint16 * EVENT_TYPES

    vals = [0] * EVENT_TYPES
    vals[0]  = 40    # OPEN
    vals[1]  = 20    # CREATE
    vals[2]  = 5     # DELETE
    vals[3]  = 40    # READ
    vals[4]  = 20    # WRITE
    vals[5]  = 10    # RENAME
    vals[6]  = 200   # MMAP
    vals[7]  = 20    # CHMOD
    vals[8]  = 5     # ENCRYPT
    vals[9]  = 2     # GETRAND
    vals[10] = 200   # LSEEK
    vals[11] = 40    # SCAN

    b['config'][ctypes.c_int(0)] = Config(
        thresholds(*vals),
        10_000_000_000, # 10 sec
        0 # min severity
    )


def update_patterns(b: BPF):
    values = [
            Pattern(0x000B0345, 0x000FFFFF),  # SCAN, OPEN, READ, WRITE, RENAME
            Pattern(0x000B0314, 0x000FFFFF),  # SCAN, OPEN, READ, CREATE, WRITE
            Pattern(0x00B04345, 0x00FFFFFF),  # SCAN, OPEN, WRITE, READ, WRITE, RENAME
            Pattern(0x00084345, 0x000FFFFF),  # ENCRYPT, WRITE, READ, WRITE, RENAME
            Pattern(0x00000345, 0x00000FFF),  # READ, WRITE, RENAME
            Pattern(0x00000082, 0x000000FF),  # ENCRYPT, DELETE
            Pattern(0x00034034, 0x00FFFFFF),  # OPEN, READ, WRITE, OPEN, READ, WRITE
            Pattern(0x00003434, 0x000FFFFF),  # OPEN, READ, WRITE, READ, WRITE
            Pattern(0x00000148, 0x00000FFF),  # CREATE, WRITE, ENCRYPT
            Pattern(0x00000045, 0x000000FF),  # WRITE, RENAME
            Pattern(0x000000B1, 0x00000FFF),  # OPEN, SCAN, CREATE
            Pattern(0x000000B1, 0x000000FF),  # SCAN, CREATE
            Pattern(0x000000B7, 0x000000FF),  # SCAN, CHMOD
            Pattern(0x00000B08, 0x00000FFF),  # SCAN, OPEN, ENC
    ]

    patterns = b['patterns']
    for k, v in enumerate(values):
        patterns[ctypes.c_int(k)] = v


def find_lib(lib: str) -> Optional[str]:
    search_roots = [
        '/usr/lib/',
        '/usr/lib/x86_64-linux-gnu/',
        '/usr/lib64/',
        '/lib/',
        '/lib/x86_64-linux-gnu/',
        '/lib64/',
        '/opt/',
        '/usr/local/lib/',
    ]
    for base in search_roots:
        if not os.path.exists(base):
            continue
        for root, _, files in os.walk(base):
            if lib in files:
                return os.path.join(root, lib)
    return None


def runas_root() -> bool:
    return os.getuid() == 0


# DECOYS INTEGRATION

def load_decoy_config(config_path: str) -> Tuple[str, str]:
    """
    Ожидается JSON:
      { "ATTR_KEY": "trusted.<...>", "ATTR_VALUE": "<...>" }
    """
    with open(config_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    key = cfg.get("ATTR_KEY", "")
    val = cfg.get("ATTR_VALUE", "")

    if not isinstance(key, str) or not isinstance(val, str) or not key or not val:
        raise ValueError("Invalid config.json: ATTR_KEY/ATTR_VALUE missing or not strings")

    return key, val


def call_decoy_placer(
    decoy_placer_path: str, 
    config_path: str, 
    roots: List[str]
) -> None:

    cmd = [decoy_placer_path, "--config", config_path, *roots]
    print("[*] Running decoy_placer:", " ".join(cmd))

    try:
        subprocess.run(cmd, input=b"\n", check=True)
    except FileNotFoundError as e:
        raise RuntimeError(f"decoy_placer not found: {decoy_placer_path}") from e
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"decoy_placer failed with exit code {e.returncode}") from e


def scan_decoys_by_xattr(roots: List[str], attr_key: str, attr_value: str) -> Tuple[List[str], List[str]]:
    """
    Возвращает (decoy_files, decoy_dirs) по факту наличия xattr key=value.
    """
    decoy_files: List[str] = []
    decoy_dirs: List[str] = []

    seen = set()

    for root in roots:
        for dirpath, _, filenames in os.walk(root, topdown=True, followlinks=False):
            try:
                if dirpath not in seen:
                    try:
                        v = os.getxattr(dirpath, attr_key)
                        if v.decode("utf-8", errors="ignore") == attr_value:
                            decoy_dirs.append(dirpath)
                            seen.add(dirpath)
                    except OSError:
                        pass

                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    if p in seen:
                        continue
                    try:
                        v = os.getxattr(p, attr_key)
                        if v.decode("utf-8", errors="ignore") == attr_value:
                            try:
                                if os.path.isdir(p):
                                    decoy_dirs.append(p)
                                else:
                                    decoy_files.append(p)
                            except OSError:
                                decoy_files.append(p)
                            seen.add(p)
                    except OSError:
                        pass

            except (PermissionError, FileNotFoundError):
                continue

    decoy_files.sort()
    decoy_dirs.sort()
    return decoy_files, decoy_dirs


def save_decoy_list(path: str, decoy_files: List[str], decoy_dirs: List[str]) -> None:
    """
    Формат: одна строка = "file:<path>" или "directory:<path>"
    """
    with open(path, "w", encoding="utf-8") as f:
        for d in decoy_dirs:
            f.write(f"directory:{d}\n")
        for p in decoy_files:
            f.write(f"file:{p}\n")


# ----------------------------- Kill helpers -----------------------------

_killed = set()
_low_slow = defaultdict(deque)

_PROTECTED_ROOTS = []

def normalize_roots(roots: List[str]) -> List[str]:
    out = []
    for r in roots:
        try:
            out.append(os.path.realpath(r))
        except OSError:
            pass
    return out

# checks if file path  is under-protected by algo
def is_protected_path(path: str) -> bool:
    if not path.startswith("/"):
        return False

    return any(path == root or path.startswith(root + os.sep) for root in _PROTECTED_ROOTS)


_entropy_cache = OrderedDict()
_entropy_last_check = OrderedDict()


def entropy_last_check_put(path: str, ts: int) -> None:
    if path in _entropy_last_check:
        _entropy_last_check.move_to_end(path)

    _entropy_last_check[path] = ts

    while len(_entropy_last_check) > ENTROPY_CACHE_MAX:
        _entropy_last_check.popitem(last=False)

def entropy_cache_put(path: str, profile) -> None:
    if path in _entropy_cache:
        _entropy_cache.move_to_end(path)

    _entropy_cache[path] = profile

    while len(_entropy_cache) > ENTROPY_CACHE_MAX:
        _entropy_cache.popitem(last=False)

LOW_SLOW_MODIFY_TYPES = {
    EventType.CREATE,
    EventType.WRITE,
    EventType.RENAME,
    EventType.DELETE,
    EventType.ENCRYPT,
}

LOW_SLOW_CONTEXT_TYPES = {
    EventType.SCAN,
    EventType.OPEN,
    EventType.READ,
}


def low_slow_score(event: Event) -> tuple[int, int, bool]:
    pid = int(event.pid)
    ts = int(event.ts)
    typ = int(event.type)

    path = event.filename.decode("utf-8", errors="replace")
    if not is_protected_path(path):
        return 0, 0, False

    if typ not in LOW_SLOW_MODIFY_TYPES and typ not in LOW_SLOW_CONTEXT_TYPES:
        return 0, 0, False

    q = _low_slow[pid]
    q.append((ts, typ, os.path.normpath(path)))

    cutoff = ts - LOW_SLOW_WINDOW_NS
    while q and q[0][0] < cutoff:
        q.popleft()

    if not q:
        return 0, 0, False

    events_seen = set()
    modified_files = set()
    modify_events = 0

    first_ts = q[0][0]
    last_ts = q[-1][0]

    for _, t, p in q:
        events_seen.add(t)

        if t in LOW_SLOW_MODIFY_TYPES:
            modify_events += 1
            modified_files.add(p)

    span_ns = max(0, last_ts - first_ts)
    span_sec = span_ns / 1_000_000_000 if span_ns > 0 else 0.0

    unique_modified = len(modified_files)

    if span_sec <= 0:
        files_per_sec = 0.0
    else:
        files_per_sec = unique_modified / span_sec

    has_read_context = (
        EventType.SCAN in events_seen
        and EventType.OPEN in events_seen
        and EventType.READ in events_seen
    )

    score = (
        unique_modified * LOW_SLOW_FILE_WEIGHT
        + modify_events * LOW_SLOW_MODIFY_EVENT_WEIGHT
    )

    triggered = (
        has_read_context
        and unique_modified >= LOW_SLOW_MIN_MODIFIED_FILES
        and modify_events >= LOW_SLOW_MIN_MODIFY_EVENTS
        and span_ns >= LOW_SLOW_MIN_SPAN_NS
        and files_per_sec <= LOW_SLOW_MAX_FILES_PER_SEC
        and score >= LOW_SLOW_MIN_SCORE
    )

    return score, unique_modified, triggered

def entropy_of_bytes(data: bytes) -> float:
    if not data:
        return 0.0

    counts = [0] * 256
    for b in data:
        counts[b] += 1

    n = len(data)
    ent = 0.0

    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)

    return ent


def file_entropy_profile(path: str):
    try:
        size = os.path.getsize(path)
        if size <= 0:
            return None
        
        if size < ENTROPY_MIN_FILE_SIZE:
            return None

        windows = min(ENTROPY_WINDOWS, max(1, size // ENTROPY_WINDOW))

        if windows <= 1:
            offsets = [0]
        else:
            max_offset = max(0, size - ENTROPY_WINDOW)
            step = max(1, max_offset // (windows - 1))
            offsets = [min(i * step, max_offset) for i in range(windows)]

        values = []

        with open(path, "rb", buffering=0) as f:
            for off in offsets:
                f.seek(off)
                data = f.read(ENTROPY_WINDOW)
                if data:
                    values.append(entropy_of_bytes(data))

        if not values:
            return None

        high_count = sum(v >= ENTROPY_HIGH_THRESHOLD for v in values)

        return {
            "size": size,
            "min": min(values),
            "max": max(values),
            "avg": sum(values) / len(values),
            "high_ratio": high_count / len(values),
        }

    except (OSError, PermissionError, FileNotFoundError):
        return None


def entropy_marker(event: Event):
    path = event.filename.decode("utf-8", errors="replace")

    if int(event.type) != EventType.WRITE:
        return None, None, False

    if not path.startswith("/") or not is_protected_path(path):
        return None, None, False

    ts = int(event.ts)
    last = _entropy_last_check.get(path)

    if last is not None and ts - last < ENTROPY_MIN_INTERVAL_NS:
        return _entropy_cache.get(path), None, False

    entropy_last_check_put(path, ts)

    before = _entropy_cache.get(path)
    after = file_entropy_profile(path)

    if after is not None:
        entropy_cache_put(path, after)

    if before is None or after is None:
        return before, after, False

    avg_delta = after["avg"] - before["avg"]
    high_ratio_delta = after["high_ratio"] - before["high_ratio"]

    hit = (
        after["high_ratio"] >= ENTROPY_HIGH_WINDOW_RATIO
        and (
            avg_delta >= ENTROPY_DELTA_THRESHOLD
            or high_ratio_delta >= 0.25
            or after["max"] >= 7.7
        )
    )

    return before, after, hit

def get_cmdline_argv(pid: int) -> List[str]:
    """
    Return argv vector from /proc/<pid>/cmdline, split by \\0.
    """
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        if not raw:
            return []
        parts = raw.split(b"\0")
        out = []
        for p in parts:
            if not p:
                continue
            out.append(p.decode("utf-8", errors="replace"))
        return out
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return []


def is_python_like(argv0: str) -> bool:
    a0 = (argv0 or "").lower()
    return ("python" in a0) or a0.endswith("/python") or a0.endswith("/python3")


def cmdline_signature(argv: List[str]) -> Tuple[str, ...]:
    """
    Signature used for safe kill-by-comm:
      - for python-like: (argv0, argv1) i.e. interpreter + script path
      - otherwise: (argv0,)
    """
    if not argv:
        return tuple()
    if is_python_like(argv[0]) and len(argv) >= 2:
        return (argv[0], argv[1])
    return (argv[0],)


import os
import sys
from app.constants import *

def safe_kill(pid: int) -> bool:
    try:
        os.kill(pid, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False
    except Exception:
        return False


def kill_process_group(pid: int):
    try:
        pgid = os.getpgid(pid)
    except (ProcessLookupError, PermissionError, OSError):
        return
    if pgid <= 0 or pgid in _killed:
        return
    _killed.add(pgid)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    except Exception:
        pass


def kill_children_procfs(pid: int):
    """
    Recursively kill children using /proc/<pid>/task/<pid>/children.
    """
    def read_children(ppid: int) -> List[int]:
        try:
            path = f"/proc/{ppid}/task/{ppid}/children"
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                s = f.read().strip()
            if not s:
                return []
            out = []
            for x in s.split():
                if x.isdigit():
                    out.append(int(x))
            return out
        except Exception:
            return []

    stack = [pid]
    seen = set([pid])
    while stack:
        cur = stack.pop()
        for ch in read_children(cur):
            if ch in seen or ch in _killed:
                continue
            seen.add(ch)
            stack.append(ch)
            _killed.add(ch)
            safe_kill(ch)


def kill_by_comm_with_cmdline(comm_name: str, target_sig: Tuple[str, ...], exclude_pid: int):
    """
    Kill processes with same comm, but only if cmdline signature matches target_sig.
    This prevents "kill all python" when the ransomware is run via python.
    """
    my_pid = os.getpid()
    for proc_entry in os.listdir("/proc"):
        if not proc_entry.isdigit():
            continue
        pid = int(proc_entry)
        if pid in _killed or pid == my_pid or pid == exclude_pid:
            continue

        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as f:
                comm = f.read().strip()
        except Exception:
            continue

        if comm != comm_name:
            continue

        argv = get_cmdline_argv(pid)
        sig = cmdline_signature(argv)
        if sig and target_sig and sig == target_sig:
            _killed.add(pid)
            safe_kill(pid)


def kill_process_tree(pid: int, comm_name: str, kill_by_comm: bool):
    """
    Fast containment:
      1) SIGKILL pid
      2) kill process group
      3) (optional) kill by comm BUT only with cmdline signature match
      4) kill children
    """
    if pid in _killed:
        return
    _killed.add(pid)

    # capture signature from the triggering PID
    argv = get_cmdline_argv(pid)
    sig = cmdline_signature(argv)

    safe_kill(pid) # pid
    kill_process_group(pid) # pgid
    if kill_by_comm and comm_name and sig:
        kill_by_comm_with_cmdline(comm_name, sig, exclude_pid=pid)

    kill_children_procfs(pid)


def save_data(
    writer: csv.writer,
    event: Event,
    ent_before=None,
    ent_after=None,
    entropy_hit=False,
    ls_score=0,
    ls_files=0,
    low_slow_hit=False,
):
    writer.writerow([
        event.ts,
        event.pid,
        event.type,
        event.flags.severity,
        event.flags.pattern_id,
        int(event.event_bitmap),
        decode_bitmap(int(event.event_bitmap)),
        *unpack_thresholds(event.flags.thresholds_crossed),
        *unpack_thresholds(event.flags.events_seen),

        "" if ent_before is None else f"{ent_before['avg']:.4f}",
        "" if ent_after is None else f"{ent_after['avg']:.4f}",
        "" if ent_after is None else f"{ent_after['max']:.4f}",
        "" if ent_after is None else f"{ent_after['high_ratio']:.4f}",
        int(entropy_hit),
        ls_score,
        ls_files,
        int(low_slow_hit),
        event.filename.decode('utf-8', errors='replace')
    ])


def make_print_event(writer: csv.writer, kill_by_comm: bool):
    def _print_event(_ctx, data, _size):
        event = ctypes.cast(data, ctypes.POINTER(Event)).contents
        if int(event.pid) == _SELF_PID:
            return

        comm = event.comm.decode('utf-8', errors='replace')
        patt = decode_pattern(event.flags.pattern_id)
        thr_s = decode_thresholds(event.flags.thresholds_crossed)

        print("%-6d %-6d %-16s %-5s %-4s %-5s %-24s %-12s %-64s" % (
            int(event.ts / 1e6),
            event.pid,
            comm,
            decode_type(event.type),
            decode_severity(event.flags.severity),
            patt,
            decode_bitmap(int(event.event_bitmap)),
            thr_s,
            event.filename.decode('utf-8', errors='replace')
        ))
        ent_before, ent_after, entropy_hit = entropy_marker(event)
        ls_score, ls_files, low_slow_hit = low_slow_score(event)

        save_data(
            writer,
            event,
            ent_before,
            ent_after,
            entropy_hit,
            ls_score,
            ls_files,
            low_slow_hit,
        )

        if entropy_hit:
            print(
                f"[ENTROPY] pid={event.pid} comm={comm} "
                f"avg_before={ent_before['avg']:.3f} "
                f"avg_after={ent_after['avg']:.3f} "
                f"max_after={ent_after['max']:.3f} "
                f"high_ratio={ent_after['high_ratio']:.2f} "
                f"path={event.filename.decode('utf-8', errors='replace')}",
                file=sys.stderr
            )

        pattern_hit = (
            int(event.flags.pattern_id) > 0
            and event_seen_match_required(int(event.flags.events_seen))
        )

        should_kill = (
            pattern_hit
            or low_slow_hit
            or (entropy_hit and int(event.type) in (EventType.WRITE, EventType.RENAME))
        )

        if low_slow_hit:
            print(
                f"[LOW-SLOW] pid={event.pid} comm={comm} "
                f"score={ls_score} files={ls_files} "
                f"entropy={int(entropy_hit)} "
                f"path={event.filename.decode('utf-8', errors='replace')}",
                file=sys.stderr
            )

        if should_kill and event.pid not in _killed:
            kill_process_tree(event.pid, comm_name=comm, kill_by_comm=kill_by_comm)

            print(
                f"[ALERT] killed pid={event.pid} comm={comm} "
                f"pattern={patt} thresholds={thr_s} "
                f"seen={decode_thresholds(event.flags.events_seen)} "
                f"low_slow={int(low_slow_hit)} entropy={int(entropy_hit)} "
                f"ls_score={ls_score} ls_files={ls_files}",
                file=sys.stderr
            )

    return _print_event



def bpf_attach_wrapper(b: BPF, pathname: str, sym: str, fn_name: str):
    try:
        b.attach_uprobe(name=pathname, sym=sym, fn_name=fn_name)
        return 0
    except Exception:
        return 1


def main():
    if not runas_root():
        print("[ERROR] You must run this program as root or with sudo.")
        sys.exit(1)

    args = parse_args()

    global _PROTECTED_ROOTS
    _PROTECTED_ROOTS = normalize_roots(args.roots)

    if args.generate_decoys:
        call_decoy_placer(args.decoy_placer, args.decoy_config, args.roots)

    try:
        attr_key, attr_value = load_decoy_config(args.decoy_config)
    except Exception as e:
        print(f"[!] Failed to load decoy config '{args.decoy_config}': {e}")
        sys.exit(1)

    decoy_files, decoy_dirs = scan_decoys_by_xattr(args.roots, attr_key, attr_value)
    save_decoy_list(args.decoy_list_out, decoy_files, decoy_dirs)

    print(f"[*] Decoy config: {args.decoy_config}")
    print(f"[*] ATTR_KEY={attr_key}")
    print(f"[*] ATTR_VALUE={attr_value}")
    print(f"[*] Decoys found: dirs={len(decoy_dirs)} files={len(decoy_files)}")
    print(f"[*] Decoy list saved to: {args.decoy_list_out}")
    print(f"[*] kill policy: pattern_id>0 AND per-file observed events include O--RWN------")
    print(f"[*] kill-by-comm: {'ON (cmdline-checked)' if args.kill_by_comm else 'OFF'}")

    bpf_dir = os.path.dirname(os.path.abspath(args.bpf))
    b = BPF(
        src_file=args.bpf,
        cflags=[
            "-Wno-macro-redefined",
            f"-I{bpf_dir}",
        ],
        debug=0x0,
    )

    update_config(b)
    update_patterns(b)

    crypto_hooks_openssl = {
        "EVP_EncryptInit_ex":   "trace_encrypt1",
        "EVP_CipherInit_ex":    "trace_encrypt1",
        "EVP_SealInit":         "trace_encrypt2",
        "EVP_EncryptUpdate":    "trace_encrypt_update",
        "EVP_EncryptFinal_ex":  "trace_encrypt_final",
        "EVP_DigestInit_ex":    "trace_digest_init",
        "AES_encrypt":          "trace_aes_encrypt",
        "AES_cbc_encrypt":      "trace_aes_cbc_encrypt",
        "AES_ctr128_encrypt":   "trace_aes_ctr_encrypt"
    }

    for lib in ['libcrypto.so.1.1', 'libcrypto.so.3']:
        pathname = find_lib(lib)
        if pathname:
            print(f"[*] FOUND openssl in {pathname}")
            for sym, fn in crypto_hooks_openssl.items():
                res = bpf_attach_wrapper(b, pathname, sym=sym, fn_name=fn)
                if res == 0:
                    print(f"[>] loaded uprobe for '{sym}' as '{fn}'")

    crypto_hooks_gcry = {
        "gcry_cipher_encrypt":  "trace_gcry_cipher_encrypt",
        "gcry_cipher_setkey":   "trace_gcry_cipher_setkey"
    }

    for lib in ['libgcrypt.so.20', 'libgcrypt.so.11', 'libgcrypt.so']:
        pathname = find_lib(lib)
        if pathname:
            print(f"[*] FOUND gcry in {pathname}")
            for sym, fn in crypto_hooks_gcry.items():
                res = bpf_attach_wrapper(b, pathname, sym=sym, fn_name=fn)
                if res == 0:
                    print(f"[>] loaded uprobe for '{sym}' as '{fn}'")

    time.sleep(1)

    with open(args.log, 'w', encoding='UTF8', newline='') as f:
        writer = csv.writer(f)

        writer.writerow([
            "TS", "PID", "TYPE", "FLAG", "PATTERN",
            "BITMAP_U32", "LAST8",
            "OPEN", "CREATE", "DELETE", "READ", "WRITE",
            "RENAME", "MMAP", "CHMOD", "ENCRYPT", "GETRAND",
            "LSEEK", "SCAN",
            "SEEN_OPEN", "SEEN_CREATE", "SEEN_DELETE", "SEEN_READ", "SEEN_WRITE",
            "SEEN_RENAME", "SEEN_MMAP", "SEEN_CHMOD", "SEEN_ENCRYPT", "SEEN_GETRAND",
            "SEEN_LSEEK", "SEEN_SCAN",
            "ENTROPY_BEFORE_AVG",
            "ENTROPY_AFTER_AVG",
            "ENTROPY_AFTER_MAX",
            "ENTROPY_AFTER_HIGH_RATIO",
            "ENTROPY_HIT",
            "LOW_SLOW_SCORE",
            "LOW_SLOW_FILES",
            "LOW_SLOW_HIT",
            "FILENAME"
        ])

        b['events'].open_ring_buffer(make_print_event(writer, kill_by_comm=args.kill_by_comm))
        print("[DETECTOR] DETECTOR_READY", flush=True)
        print("[DETECTOR] Printing events..., CTRL+C to exit...")
        print(
            "%-6s %-6s %-16s %-5s %-4s %-5s %-24s %-12s %-64s" %
            ("TS", "PID", "COMM", "TYPE", "FLAG", "PATT", "LAST8", "THRESHOLDS", "FILENAME")
        )

        try:
            while True:
                b.ring_buffer_consume()
                time.sleep(0.2)
        except KeyboardInterrupt:
            print("\n[*] Stopped.")
            return


if __name__ == '__main__':
    main()