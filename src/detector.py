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

EVENT_TYPES = 12


class EventType:
    OPEN    = 0
    CREATE  = 1
    DELETE  = 2
    READ    = 3
    WRITE   = 4
    RENAME  = 5
    MMAP    = 6
    CHMOD   = 7
    ENCRYPT = 8
    GETRAND = 9
    LSEEK   = 10
    SCAN    = 11


# kill policy
# require: pattern matched AND thresholds include at least O--RWN------
# letters = ["O","C","D","R","W","N","M","H","E","G","L","S"]
REQ_THRESH_MASK = (
    (1 << EventType.OPEN)  |
    (1 << EventType.READ)  |
    (1 << EventType.WRITE) |
    (1 << EventType.RENAME)
)


def thresholds_match_required(mask: int) -> bool:
    v = int(mask)
    return (v & REQ_THRESH_MASK) == REQ_THRESH_MASK


# eBPF structs/config

class Config(ctypes.Structure):
    _fields_ = [
        ('thresholds', ctypes.c_uint16 * EVENT_TYPES),
        ('reset_period_ns', ctypes.c_uint64),
        ('min_severity', ctypes.c_uint8),
    ]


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

    # reset_period_ns = 10s, min_severity=0
    b['config'][ctypes.c_int(0)] = Config(thresholds(*vals), 10_000_000_000, 0)


class Pattern(ctypes.Structure):
    _fields_ = [
        ('bitmap', ctypes.c_uint32),
        ('bitmask', ctypes.c_uint32),
    ]


BITS_PER_EVENT = 4
EVENT_MASK = (1 << BITS_PER_EVENT) - 1
BITMAP_EVENTS = 8


def update_patterns(b: BPF):
    values = [
            Pattern(0x00000345, 0x00000FFF),  #  1) READ, WRITE, RENAME
            Pattern(0x00000082, 0x000000FF),  #  2) ENCRYPT, DELETE
            Pattern(0x00034034, 0x00FFFFFF),  #  3) OPEN, READ, WRITE, OPEN, READ, WRITE
            Pattern(0x00000148, 0x00000FFF),  #  5) CREATE, WRITE, ENCRYPT
            Pattern(0x00000045, 0x000000FF),  #  6) WRITE, RENAME
            Pattern(0x000000B1, 0x00000FFF),  #  7) OPEN, SCAN, CREATE
            Pattern(0x000000B1, 0x000000FF),  #  8) SCAN, CREATE
            Pattern(0x000000B7, 0x000000FF),  #  9) SCAN, CHMOD
            Pattern(0x00000B08, 0x00000FFF),  # 10) SCAN, OPEN, ENC
            Pattern(0x00084345, 0x000FFFFF),  # 11) ENCRYPT, WRITE, READ, WRITE, RENAME
    ]

    patterns = b['patterns']
    for k, v in enumerate(values):
        patterns[ctypes.c_int(k)] = v


class Flags(ctypes.Structure):
    _fields_ = [
        ('severity', ctypes.c_uint8),
        ('pattern_id', ctypes.c_uint8),
        ('thresholds_crossed', ctypes.c_uint16),
    ]


FILENAME_SIZE = 64
TASK_COMM_LEN = 16


class Event(ctypes.Structure):
    _fields_ = [
        ('ts', ctypes.c_uint64),
        ('pid', ctypes.c_uint32),
        ('type', ctypes.c_uint),
        ('flags', Flags),
        ('event_bitmap', ctypes.c_uint32),
        ('filename', ctypes.c_char * FILENAME_SIZE),
        ('comm', ctypes.c_char * TASK_COMM_LEN),
    ]


_EVENT_TYPE_NAMES = [
    "Open", "Crea", "Del",
    "Read", "Write", "Ren",
    "Mmap", "Chmod", "Enc",
    "Rand", "Lseek", "Scan"
]


def decode_type(t: ctypes.c_uint) -> str:
    v = int(t)
    return _EVENT_TYPE_NAMES[v] if 0 <= v < len(_EVENT_TYPE_NAMES) else "UNK"


def decode_severity(s: ctypes.c_uint8) -> str:
    name = {0: "OK", 1: "MIN", 2: "MAJ"}
    return name.get(int(s), "UNK")


def decode_pattern(p: ctypes.c_uint8) -> str:
    v = int(p)
    return "P%d" % v if v > 0 else "-"


def decode_thresholds(mask: int) -> str:
    letters = ["O", "C", "D", "R", "W", "N", "M", "H", "E", "G", "L", "S"]
    out = []
    v = int(mask)
    for i in range(EVENT_TYPES):
        out.append(letters[i] if (v & (1 << i)) else "-")
    return "".join(out)


def unpack_thresholds(mask: int):
    v = int(mask)
    return [1 if (v & (1 << k)) else 0 for k in range(EVENT_TYPES)]


# newest on the left
def decode_bitmap(bitmap: int) -> str:
    v = int(bitmap)
    if v == 0xFFFFFFFF:
        return "-"
    evs = []
    for i in range(BITMAP_EVENTS):
        t = (v >> (i * BITS_PER_EVENT)) & EVENT_MASK
        if t == 0xF:
            break
        if 0 <= t < len(_EVENT_TYPE_NAMES):
            evs.append(_EVENT_TYPE_NAMES[t])
        else:
            evs.append(f"T{t}")
    return ",".join(evs) if evs else "-"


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


def call_decoy_placer(decoy_placer_path: str, config_path: str, roots: List[str]) -> None:
    """
    Запускает decoy_placer и автоматически "нажимает Enter",
    чтобы пройти интерактивный этап (getchar()).
    """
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

LOW_SLOW_WINDOW_NS = 30 * 60 * 1_000_000_000  # 30 минут
LOW_SLOW_MIN_FILES = 8
LOW_SLOW_MIN_SCORE = 14

LOW_SLOW_WEIGHTS = {
    EventType.OPEN: 1,
    EventType.READ: 2,
    EventType.WRITE: 3,
    EventType.RENAME: 4,
    EventType.DELETE: 4,
    EventType.ENCRYPT: 5,
    EventType.GETRAND: 3,
    EventType.SCAN: 1,
}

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


def is_protected_path(path: str) -> bool:
    if not path.startswith("/"):
        return False

    return any(path == root or path.startswith(root + os.sep) for root in _PROTECTED_ROOTS)

ENTROPY_WINDOW = 4096
ENTROPY_WINDOWS = 16
ENTROPY_HIGH_THRESHOLD = 7.2
ENTROPY_DELTA_THRESHOLD = 1.0
ENTROPY_HIGH_WINDOW_RATIO = 0.35

ENTROPY_CACHE_MAX = 4096
_entropy_cache = OrderedDict()

ENTROPY_MIN_INTERVAL_NS = 2 * 1_000_000_000
_entropy_last_check = OrderedDict()

ENTROPY_MIN_FILE_SIZE = 8192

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

def low_slow_score(event: Event) -> tuple[int, int, bool]:
    pid = int(event.pid)
    ts = int(event.ts)

    typ = int(event.type)
    if typ not in LOW_SLOW_WEIGHTS:
        return 0, 0, False

    path = event.filename.decode("utf-8", errors="replace")
    if not path.startswith("/") or not is_protected_path(path):
        return 0, 0, False

    q = _low_slow[pid]
    q.append((ts, typ, path))

    cutoff = ts - LOW_SLOW_WINDOW_NS
    while q and q[0][0] < cutoff:
        q.popleft()

    score = 0
    files = set()

    for _, t, p in q:
        score += LOW_SLOW_WEIGHTS.get(t, 0)
        if p and p.startswith("/") and not p.startswith(("/proc/", "/sys/", "/run/", "/dev/")):
            files.add(p)

    triggered = score >= LOW_SLOW_MIN_SCORE and len(files) >= LOW_SLOW_MIN_FILES
    return score, len(files), triggered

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
            and thresholds_match_required(int(event.flags.thresholds_crossed))
        )

        should_kill = pattern_hit or (low_slow_hit and entropy_hit)

        if should_kill and event.pid not in _killed:
            kill_process_tree(event.pid, comm_name=comm, kill_by_comm=kill_by_comm)

            print(
                f"[ALERT] killed pid={event.pid} comm={comm} "
                f"pattern={patt} thresholds={thr_s} "
                f"low_slow={int(low_slow_hit)} entropy={int(entropy_hit)} "
                f"ls_score={ls_score} ls_files={ls_files}",
                file=sys.stderr
            )

    return _print_event


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="eBPF ransomware detector with optional decoy generation"
    )

    p.add_argument("--bpf", default="bpf.c", help="Path to BPF C source (default: bpf.c)")
    p.add_argument("--log", default="log.csv", help="CSV log path (default: log.csv)")

    p.add_argument(
        "--kill-by-comm",
        action="store_true",
        help="Also kill processes with the same comm, but only if cmdline signature matches (prevents killing all python)"
    )

    p.add_argument("--generate-decoys", action="store_true", help="Run decoy_placer before starting detector")
    p.add_argument("--decoy-placer", default="./decoy_placer", help="Path to decoy_placer binary (default: ./decoy_placer)")
    p.add_argument(
        "--decoy-config", default="/etc/decoy_placer/decoy_config.json",
        help="Config JSON for decoy_placer and for xattr scan (default: /etc/decoy_placer/decoy_config.json)"
    )
    p.add_argument(
        "--decoy-list-out", default="decoys.list",
        help="Where to save detected decoy objects list (default: decoys.list)"
    )

    p.add_argument(
        "roots", nargs="+",
        help="Root directories to protect/scan (passed to decoy_placer as well)"
    )

    return p.parse_args()


def bpf_attach_wrapper(b: BPF, pathname: str, sym: str, fn_name: str):
    try:
        b.attach_uprobe(name=pathname, sym=sym, fn_name=fn_name)
        return 0
    except Exception:
        return 1


def main():
    if not runas_root():
        print("You must run this program as root or with sudo.")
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
    print(f"[*] kill policy: pattern_id>0 AND thresholds include O--RWN------")
    print(f"[*] kill-by-comm: {'ON (cmdline-checked)' if args.kill_by_comm else 'OFF'}")

    b = BPF(src_file=args.bpf, cflags=["-Wno-macro-redefined"], debug=0xA)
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

        print("[*] Printing events..., CTRL+C to exit...")
        print("%-6s %-6s %-16s %-5s %-4s %-5s %-24s %-12s %-64s" %
              ("TS", "PID", "COMM", "TYPE", "FLAG", "PATT", "LAST8", "THRESHOLDS", "FILENAME"))

        try:
            while True:
                b.ring_buffer_consume()
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[*] Stopped.")
            return


if __name__ == '__main__':
    main()
