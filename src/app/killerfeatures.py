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