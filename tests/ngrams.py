#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
from collections import Counter, deque
from typing import Iterable, Optional, Tuple


def parse_line(line: str) -> Optional[Tuple[int, str, str]]:
    """
    Ожидаемый формат строк (как в revil-log.txt):
      <ts> <pid> <comm> <Event> <SEV> <pattern_id> <bitmap> <path...>

    Возвращает: (pid, comm, event) или None, если строка не распарсилась.
    """
    s = line.strip()
    if not s:
        return None

    parts = s.split()
    # Минимум 4 поля нужно, чтобы взять pid/comm/event
    if len(parts) < 4:
        return None

    # Пример: 10744917 57280 revil.elf Lseek MIN - OCDRW--H-GLS /work/...
    try:
        pid = int(parts[1])
    except ValueError:
        return None

    comm = parts[2]
    event = parts[3]
    return pid, comm, event


def ngram_counters_from_log(
    fp: Iterable[str],
    pid: Optional[int],
    comm: Optional[str],
    n_min: int,
    n_max: int,
    ignore_events: set[str],
) -> Counter:
    """
    Один проход по логу:
    - фильтрация по PID или comm
    - игнорирование "шумовых" событий (например, Lseek)
    - подсчёт N-грамм n_min..n_max
    """
    window = deque(maxlen=n_max)
    counts: Counter = Counter()

    for line in fp:
        parsed = parse_line(line)
        if parsed is None:
            continue

        lp, lc, ev = parsed

        if pid is not None and lp != pid:
            continue
        if comm is not None and lc != comm:
            continue
        if ev in ignore_events:
            continue

        window.append(ev)

        # Обновляем все N-граммы, которые заканчиваются на текущем событии
        wlen = len(window)
        for n in range(n_min, n_max + 1):
            if wlen >= n:
                gram = tuple(list(window)[-n:])
                counts[gram] += 1

    return counts


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Выделение наиболее частых N-грамм (3/4/5) событий по PID или имени процесса из лог-файла."
    )
    ap.add_argument("logfile", help="Путь к лог-файлу (например, revil-log.txt)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--pid", type=int, help="PID процесса (например, 57280)")
    g.add_argument("--comm", type=str, help="Имя процесса/comm (например, revil.elf)")

    ap.add_argument("--nmin", type=int, default=3, help="Минимальная длина N-граммы (по умолчанию 3)")
    ap.add_argument("--nmax", type=int, default=5, help="Максимальная длина N-граммы (по умолчанию 5)")
    ap.add_argument("--top", type=int, default=30, help="Сколько N-грамм вывести (по умолчанию 30)")
    ap.add_argument(
        "--ignore",
        type=str,
        default="",
        help="Список событий для игнора через запятую (например: Lseek,Scan,Chmod). По умолчанию пусто.",
    )
    ap.add_argument(
        "--separate",
        action="store_true",
        help="Считать и выводить ТОП отдельно для каждой длины n (3 отдельно, 4 отдельно, 5 отдельно).",
    )

    args = ap.parse_args()

    if args.nmin < 1 or args.nmax < args.nmin:
        ap.error("Некорректные значения nmin/nmax")

    ignore_events = {x.strip() for x in args.ignore.split(",") if x.strip()}

    with open(args.logfile, "r", errors="replace") as f:
        if not args.separate:
            counts = ngram_counters_from_log(
                f, pid=args.pid, comm=args.comm,
                n_min=args.nmin, n_max=args.nmax,
                ignore_events=ignore_events
            )
            print(f"TOP {args.top} N-грамм (n={args.nmin}..{args.nmax}) "
                  f"для {'PID='+str(args.pid) if args.pid is not None else 'comm='+args.comm}")
            if ignore_events:
                print(f"Игнорируются события: {', '.join(sorted(ignore_events))}")
            for gram, c in counts.most_common(args.top):
                print(f"{c:7d}  {' '.join(gram)}")
        else:
            # Отдельный TOP по каждой длине n.
            # Чтобы не читать файл 3 раза, сначала соберём общий счётчик,
            # затем отфильтруем по длинам.
            counts = ngram_counters_from_log(
                f, pid=args.pid, comm=args.comm,
                n_min=args.nmin, n_max=args.nmax,
                ignore_events=ignore_events
            )
            for n in range(args.nmin, args.nmax + 1):
                filtered = Counter({k: v for k, v in counts.items() if len(k) == n})
                print()
                print(f"TOP {args.top} {n}-грамм "
                      f"для {'PID='+str(args.pid) if args.pid is not None else 'comm='+args.comm}")
                if ignore_events:
                    print(f"Игнорируются события: {', '.join(sorted(ignore_events))}")
                for gram, c in filtered.most_common(args.top):
                    print(f"{c:7d}  {' '.join(gram)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
