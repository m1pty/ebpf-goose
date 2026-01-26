#!/usr/bin/env python3
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

# [pid 1234] openat(
RE_CALL = re.compile(r'^(?:\[\s*pid\s+(?P<pid>\d+)\]\s+)?(?P<sc>[a-zA-Z_][a-zA-Z0-9_]*)\(')

# [pid 1234] <... openat resumed>
RE_RESUMED = re.compile(r'^(?:\[\s*pid\s+(?P<pid>\d+)\]\s+)?<\.\.\.\s+(?P<sc>[a-zA-Z_][a-zA-Z0-9_]*)\s+resumed>')

# Для отбрасывания "+++ exited", "--- SIGCHLD", "strace: Process ..."
RE_NOISE = re.compile(r'^\+\+\+|^---|^strace:')

def iter_trace_lines(paths):
    for p in paths:
        with p.open('r', errors='replace') as f:
            for line in f:
                yield p.name, line.rstrip('\n')

def extract_syscall(line: str):
    if RE_NOISE.match(line):
        return None, None

    m = RE_CALL.match(line)
    if m:
        pid = m.group('pid') or "0"   # если pid нет (редко), считаем "0"
        return pid, m.group('sc')

    m = RE_RESUMED.match(line)
    if m:
        pid = m.group('pid') or "0"
        return pid, m.group('sc')

    return None, None

def add_trigrams(seq, counter: Counter):
    # seq: list[str] syscall names in order
    if len(seq) < 3:
        return
    for i in range(len(seq) - 2):
        counter[(seq[i], seq[i+1], seq[i+2])] += 1

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <tracefile or glob> [topN]", file=sys.stderr)
        sys.exit(2)

    pattern = sys.argv[1]
    topn = int(sys.argv[2]) if len(sys.argv) >= 3 else 20

    import glob
    from pathlib import Path

    if any(ch in pattern for ch in "*?[]"):
        paths = [Path(p) for p in sorted(glob.glob(pattern))]
    else:
        paths = [Path(pattern)]

    paths = [p for p in paths if p.exists() and p.is_file()]
    if not paths:
        print(f"No files match: {pattern}", file=sys.stderr)
        sys.exit(1)

    # syscall sequence per pid (и per file, если -ff)
    seq_by_pid = defaultdict(list)

    # Если вы используете -ff, в каждом файле обычно один PID.
    # Но мы всё равно извлекаем PID из строки, чтобы работать и с -f одним файлом.
    for fname, line in iter_trace_lines(paths):
        pid, sc = extract_syscall(line)
        if pid and sc:
            seq_by_pid[pid].append(sc)

    trigram_total = Counter()
    trigram_by_pid = {}

    for pid, seq in seq_by_pid.items():
        c = Counter()
        add_trigrams(seq, c)
        trigram_by_pid[pid] = c
        trigram_total.update(c)

    print(f"Loaded files: {len(paths)}")
    print(f"PIDs seen: {len(seq_by_pid)}")
    print()

    print(f"Top {topn} trigrams (GLOBAL):")
    for tri, cnt in trigram_total.most_common(topn):
        print(f"{cnt:8d}  {tri[0]} -> {tri[1]} -> {tri[2]}")
    print()

    # Топ по PID (можно оставить только несколько PID, если много)
    print(f"Top {min(topn,10)} trigrams per PID (first few PIDs):")
    for pid in sorted(trigram_by_pid.keys())[:10]:
        print(f"\nPID {pid}:")
        for tri, cnt in trigram_by_pid[pid].most_common(min(topn,10)):
            print(f"{cnt:8d}  {tri[0]} -> {tri[1]} -> {tri[2]}")

if __name__ == "__main__":
    main()
