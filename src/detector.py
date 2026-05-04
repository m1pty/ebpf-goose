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
            Pattern(0x00B03435, 0x00FFFFFF),  # SCAN, OPEN, READ, WRITE, READ, RENAME
            Pattern(0x00703434, 0x00FFFFFF),  # CHMOD, OPEN, READ, WRITE, READ, WRITE
            Pattern(0x00084345, 0x000FFFFF),  # ENCRYPT, WRITE, READ, WRITE, RENAME
            Pattern(0x00000345, 0x00000FFF),  # READ, WRITE, RENAME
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
    # { "ATTR_KEY": "trusted.<...>", "ATTR_VALUE": "<...>" }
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
    with open(path, "w", encoding="utf-8") as f:
        for d in decoy_dirs:
            f.write(f"directory:{d}\n")
        for p in decoy_files:
            f.write(f"file:{p}\n")


# KILL HELPERS

_killed_pids = set()
_killed_pgids = set()

_proc_meta = OrderedDict()
_PROC_META_MAX = 8192

_PROTECTED_ROOTS: List[str] = []
_PROTECTED_ALIASES: List[Tuple[str, str]] = []

_PATH_RESOLVE_CACHE = OrderedDict()
_PATH_RESOLVE_CACHE_MAX = 8192

def proc_meta_put(pid: int, pgid: int, comm: str, ts: int):
    if pid <= 1 or pgid <= 1:
        return

    _proc_meta[pid] = {
        "pgid": int(pgid),
        "comm": comm,
        "ts": int(ts),
    }
    _proc_meta.move_to_end(pid)

    while len(_proc_meta) > _PROC_META_MAX:
        _proc_meta.popitem(last=False)


def proc_meta_get(pid: int):
    meta = _proc_meta.get(pid)
    if meta is not None:
        _proc_meta.move_to_end(pid)
    return meta


def normalize_roots(roots: List[str]) -> List[str]:
    out = set()

    for r in roots:
        if not r:
            continue
        try:
            out.add(os.path.realpath(os.path.abspath(r)))
        except OSError:
            continue

    return sorted(out)


def build_protected_aliases(roots: List[str]) -> List[Tuple[str, str]]:
    aliases = []

    for host_root in roots:
        host_root = os.path.normpath(host_root)
        base = os.path.basename(host_root.rstrip(os.sep))

        if base:
            aliases.append((os.sep + base, host_root))

        aliases.append((host_root, host_root))

    aliases.sort(key=lambda x: len(x[0]), reverse=True)
    return aliases


def _path_under(path: str, root: str) -> bool:
    path = os.path.normpath(path)
    root = os.path.normpath(root)
    return path == root or path.startswith(root + os.sep)


def is_protected_path(path: str) -> bool:
    if not path or not path.startswith(os.sep):
        return False

    path = os.path.normpath(path)
    return any(_path_under(path, root) for root in _PROTECTED_ROOTS)


def _cache_get(key):
    try:
        val = _PATH_RESOLVE_CACHE[key]
        _PATH_RESOLVE_CACHE.move_to_end(key)
        return val
    except KeyError:
        return None


def _cache_put(key, val):
    _PATH_RESOLVE_CACHE[key] = val
    _PATH_RESOLVE_CACHE.move_to_end(key)

    while len(_PATH_RESOLVE_CACHE) > _PATH_RESOLVE_CACHE_MAX:
        _PATH_RESOLVE_CACHE.popitem(last=False)


def apply_protected_alias(raw_path: str) -> Optional[str]:
    if not raw_path or not raw_path.startswith(os.sep):
        return None

    raw_path = os.path.normpath(raw_path)

    for guest_root, host_root in _PROTECTED_ALIASES:
        guest_root = os.path.normpath(guest_root)
        host_root = os.path.normpath(host_root)

        if raw_path == guest_root:
            return host_root

        if raw_path.startswith(guest_root + os.sep):
            suffix = raw_path[len(guest_root):].lstrip(os.sep)
            return os.path.normpath(os.path.join(host_root, suffix))

    return None


def normalize_event_path(pid: int, raw_path: str) -> Optional[str]:
    if not raw_path:
        return None

    path = os.path.normpath(raw_path)
    if not path.startswith(os.sep):
        return None

    pid = int(pid)
    if is_protected_path(path):
        return path

    cache_key = (pid, path)
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    resolved = None
    proc_root_path = os.path.join(f"/proc/{pid}/root", path.lstrip(os.sep))

    try:
        if os.path.exists(proc_root_path):
            rp = os.path.realpath(proc_root_path)
            rp = os.path.normpath(rp)

            if is_protected_path(rp):
                resolved = rp
    except OSError:
        resolved = None

    if resolved is None:
        aliased = apply_protected_alias(path)
        if aliased and is_protected_path(aliased):
            resolved = aliased

    if resolved is not None:
        _cache_put(cache_key, resolved)

    return resolved


def protected_event_path(event: Event) -> Optional[str]:
    raw = event.filename.decode("utf-8", errors="replace")
    path = normalize_event_path(int(event.pid), raw)

    if path and is_protected_path(path):
        return path

    return None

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

_low_slow = defaultdict(deque)
_low_slow_file_state = defaultdict(dict)

LOW_SLOW_MODIFY_TYPES = {
    EventType.CREATE,
    EventType.WRITE,
    EventType.RENAME,
    EventType.DELETE,
    EventType.ENCRYPT,
}

LOW_SLOW_CONTEXT_TYPES = {
    EventType.OPEN,
    EventType.READ,
    EventType.SCAN,
}

LOW_SLOW_RELEVANT_TYPES = LOW_SLOW_MODIFY_TYPES | LOW_SLOW_CONTEXT_TYPES


def _event_bit(t: int) -> int:
    return 1 << int(t)


LOW_SLOW_OPEN_READ_MASK = (
    _event_bit(EventType.OPEN)
    | _event_bit(EventType.READ)
)

LOW_SLOW_CONTEXT_MASK = (
    _event_bit(EventType.OPEN)
    | _event_bit(EventType.READ)
    | _event_bit(EventType.SCAN)
)

LOW_SLOW_MODIFY_MASK = 0
for _t in LOW_SLOW_MODIFY_TYPES:
    LOW_SLOW_MODIFY_MASK |= _event_bit(_t)


def low_slow_score(event: Event) -> tuple[int, int, bool]:
    pid = int(event.pid)
    ts = int(event.ts)
    typ = int(event.type)

    if typ not in LOW_SLOW_RELEVANT_TYPES:
        return 0, 0, False

    path = protected_event_path(event)
    if path is None:
        return 0, 0, False

    cutoff = ts - LOW_SLOW_WINDOW_NS

    file_state = _low_slow_file_state[pid]
    st = file_state.get(path)

    if st is None:
        st = {
            "seen_mask": 0,
            "first_ts": ts,
            "last_ts": ts,
            "counted": False,
        }
        file_state[path] = st

    st["seen_mask"] = int(st["seen_mask"]) | _event_bit(typ)
    st["last_ts"] = ts

    seen_mask = int(st["seen_mask"])

    has_open_read = (seen_mask & LOW_SLOW_OPEN_READ_MASK) == LOW_SLOW_OPEN_READ_MASK
    has_modify = bool(seen_mask & LOW_SLOW_MODIFY_MASK)
    is_modify = typ in LOW_SLOW_MODIFY_TYPES

    if has_open_read and has_modify and not st["counted"]:
        _low_slow[pid].append((ts, path, typ))
        st["counted"] = True

    q = _low_slow[pid]

    while q and q[0][0] < cutoff:
        q.popleft()

    stale_paths = [
        p for p, s in file_state.items()
        if int(s.get("last_ts", 0)) < cutoff
    ]

    for p in stale_paths:
        file_state.pop(p, None)

    if not q:
        return 0, 0, False

    unique_files = {p for _, p, _ in q}
    files = len(unique_files)
    modify_events = len(q)

    first_ts = q[0][0]
    last_ts = q[-1][0]

    span_ns = max(0, last_ts - first_ts)
    span_sec = span_ns / 1_000_000_000 if span_ns > 0 else 0.0
    files_per_sec = files / span_sec if span_sec > 0 else 0.0

    score = files * LOW_SLOW_FILE_WEIGHT + modify_events * LOW_SLOW_MODIFY_EVENT_WEIGHT

    triggered = (
        files >= LOW_SLOW_MIN_MODIFIED_FILES
        and modify_events >= LOW_SLOW_MIN_MODIFY_EVENTS
        and span_ns >= LOW_SLOW_MIN_SPAN_NS
        and files_per_sec <= LOW_SLOW_MAX_FILES_PER_SEC
        and score >= LOW_SLOW_MIN_SCORE
    )

    return score, files, triggered

def entropy_marker(event: Event):
    if int(event.type) != EventType.WRITE:
        return None, None, False

    path = protected_event_path(event)
    if path is None:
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
    if not argv:
        return tuple()
    if is_python_like(argv[0]) and len(argv) >= 2:
        return (argv[0], argv[1])
    return (argv[0],)


def proc_pgid(pid: int) -> int:
    try:
        return os.getpgid(pid)
    except (ProcessLookupError, PermissionError, OSError):
        return -1


def proc_children(pid: int) -> List[int]:
    try:
        path = f"/proc/{pid}/task/{pid}/children"
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            s = f.read().strip()
        if not s:
            return []
        return [int(x) for x in s.split() if x.isdigit()]
    except Exception:
        return []


def collect_descendants(pid: int) -> List[int]:
    out = []
    stack = proc_children(pid)
    seen = set()

    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        out.append(cur)
        stack.extend(proc_children(cur))

    return out


def safe_kill(pid: int) -> bool:
    if pid <= 1:
        return False

    my_pid = os.getpid()
    if pid == my_pid:
        return False

    if pid in _killed_pids:
        return False

    _killed_pids.add(pid)

    try:
        os.kill(pid, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False
    except Exception:
        return False


def safe_killpg(pgid: int) -> bool:
    if pgid <= 1:
        return False

    my_pgid = proc_pgid(os.getpid())
    if pgid == my_pgid:
        return False

    if pgid in _killed_pgids:
        return False

    _killed_pgids.add(pgid)

    try:
        os.killpg(pgid, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False
    except Exception:
        return False


def kill_by_comm_with_cmdline(comm_name: str, target_sig: Tuple[str, ...], exclude_pid: int):
    my_pid = os.getpid()

    for proc_entry in os.listdir("/proc"):
        if not proc_entry.isdigit():
            continue

        pid = int(proc_entry)

        if pid in _killed_pids or pid == my_pid or pid == exclude_pid:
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
            safe_kill(pid)


def kill_process_tree(pid: int, comm_name: str, kill_by_comm: bool):
    result = {
        "pid": pid,
        "pgid": -1,
        "descendants": 0,
        "killpg": False,
        "killpid": False,
    }

    if pid <= 1:
        return result

    argv = get_cmdline_argv(pid)
    sig = cmdline_signature(argv)

    pgid = proc_pgid(pid)

    if pgid <= 1:
        meta = proc_meta_get(pid)
        if meta:
            pgid = int(meta.get("pgid", -1))

    descendants = collect_descendants(pid)

    result["pgid"] = pgid
    result["descendants"] = len(descendants)

    if pgid > 1:
        result["killpg"] = safe_killpg(pgid)

    result["killpid"] = safe_kill(pid)

    for ch in descendants:
        safe_kill(ch)

    if kill_by_comm and comm_name and sig:
        kill_by_comm_with_cmdline(comm_name, sig, exclude_pid=pid)

    return result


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

import time
from datetime import datetime, timezone

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def make_print_event(writer: csv.writer, kill_by_comm: bool):
    def _print_event(_ctx, data, _size):
        event = ctypes.cast(data, ctypes.POINTER(Event)).contents
        if int(event.pid) == _SELF_PID:
            return

        comm = event.comm.decode('utf-8', errors='replace')

        event_pid = int(event.pid)
        pgid_now = proc_pgid(event_pid)
        if pgid_now > 1:
            proc_meta_put(event_pid, pgid_now, comm, int(event.ts))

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
        ls_score, ls_files, low_slow_hit = low_slow_score(event)
        ent_before, ent_after, entropy_hit = entropy_marker(event)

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

        event_pid = int(event.pid)
        if low_slow_hit and event_pid not in _killed_pids:
            print(
                f"[LOW-SLOW] pid={event_pid} comm={comm} "
                f"score={ls_score} files={ls_files} "
                f"entropy={int(entropy_hit)} "
                f"path={event.filename.decode('utf-8', errors='replace')}",
                file=sys.stderr
            )

        if should_kill and event_pid not in _killed_pids:
            kill_info = kill_process_tree(event_pid, comm_name=comm, kill_by_comm=kill_by_comm)

            print(
                f"{now_iso()} [ALERT] killed pid={event_pid} "
                f"pgid={kill_info['pgid']} "
                f"killpg={int(kill_info['killpg'])} "
                f"killpid={int(kill_info['killpid'])} "
                f"desc={kill_info['descendants']} "
                f"comm={comm} pattern={patt} thresholds={thr_s} "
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

    global _PROTECTED_ROOTS, _PROTECTED_ALIASES

    _PROTECTED_ROOTS = normalize_roots(args.roots)
    _PROTECTED_ALIASES = build_protected_aliases(_PROTECTED_ROOTS)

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
    print(f"[*] kill mode: process-group first, then pid/descendants")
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