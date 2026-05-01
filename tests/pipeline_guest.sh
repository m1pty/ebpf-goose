#!/usr/bin/env bash
set -euo pipefail

COMMANDS_FILE="${1:-/opt/ebpf-goose/tests/infection_commands.txt}"

PROJECT_DIR="/opt/ebpf-goose"
SRC_DIR="${PROJECT_DIR}/src"
TESTS_DIR="${PROJECT_DIR}/tests"

TEST_ROOT="/home/vagrant/ransom-test"
PROTECTED_DIR="${TEST_ROOT}/protected"
RUNS_DIR="${TEST_ROOT}/runs"

MOCK_FS="/usr/local/bin/mock_fs.sh"
FS_SNAP="${TESTS_DIR}/fs_snap.py"
FS_DIFF="${TESTS_DIR}/fs_diff.py"

BPF_FILE="${SRC_DIR}/bpf.c"
DETECTOR="${SRC_DIR}/detector.py"

mkdir -p "${RUNS_DIR}"

if [[ ! -f "${COMMANDS_FILE}" ]]; then
  echo "[-] commands file not found: ${COMMANDS_FILE}" >&2
  exit 2
fi

run_id="$(date -u +%Y%m%dT%H%M%SZ)"
session_dir="${RUNS_DIR}/${run_id}"
mkdir -p "${session_dir}"

echo "[*] run_id=${run_id}"
echo "[*] output=${session_dir}"

while IFS= read -r line; do
  [[ -z "${line}" ]] && continue
  [[ "${line}" =~ ^[[:space:]]*# ]] && continue

  name="${line%%::*}"
  cmd="${line#*::}"

  if [[ -z "${name}" || -z "${cmd}" || "${name}" == "${cmd}" ]]; then
    echo "[!] skip malformed line: ${line}" >&2
    continue
  fi

  case "${name}" in
    *[!a-zA-Z0-9._-]*)
      echo "[!] skip unsafe test name: ${name}" >&2
      continue
      ;;
  esac

  test_dir="${session_dir}/${name}"
  mkdir -p "${test_dir}"

  echo
  echo "============================================================"
  echo "[*] TEST: ${name}"
  echo "[*] CMD : ${cmd}"
  echo "============================================================"

  echo "[*] recreate pseudo filesystem"
  sudo rm -rf "${PROTECTED_DIR:?}"/*
  sudo -u vagrant "${MOCK_FS}" "${PROTECTED_DIR}" 3 5 1500 1 3 8 20 2 3 123

  echo "[*] snapshot before"
  python3 "${FS_SNAP}" \
    --root "${PROTECTED_DIR}" \
    --out "${test_dir}/before.json"

  echo "[*] start detector"
  detector_log="${test_dir}/detector.csv"
  detector_stdout="${test_dir}/detector.stdout.log"
  decoy_list="${test_dir}/decoys.list"

  cd "${test_dir}"

  sudo env PYTHONUNBUFFERED=1 python3 -u "${DETECTOR}" \
    --bpf "${BPF_FILE}" \
    --log "${detector_log}" \
    --decoy-list-out "${decoy_list}" \
    "${PROTECTED_DIR}" \
    >"${detector_stdout}" 2>&1 &

  detector_pid="$!"

  echo "[*] wait detector readiness"

  detector_ready=0
  for _ in $(seq 1 180); do
    if grep -q "\[\*\] DETECTOR_READY" "${detector_stdout}" 2>/dev/null; then
      detector_ready=1
      break
    fi

    if ! kill -0 "${detector_pid}" 2>/dev/null; then
      echo "[-] detector exited before readiness"
      cat "${detector_stdout}" || true
      exit 1
    fi

    sleep 0.5
  done

  if [[ "${detector_ready}" -ne 1 ]]; then
    echo "[-] detector did not become ready"
    cat "${detector_stdout}" || true
    sudo kill -TERM "${detector_pid}" 2>/dev/null || true
    exit 1
  fi

  echo "[*] detector ready"

  echo "[*] run infection command"
  started_ns="$(date +%s%N)"
  set +e
  timeout --preserve-status 180s bash -lc "${cmd}" \
    >"${test_dir}/infection.stdout.log" \
    2>"${test_dir}/infection.stderr.log"
  rc="$?"
  set -e
  ended_ns="$(date +%s%N)"

    echo "[*] infection finished: rc=${rc}"

  termination_reason="normal_or_application_exit"
  signal_number=""
  signal_name=""
  killed_by_signal=0

  if [[ "${rc}" -eq 124 ]]; then
    termination_reason="timeout_expired"
    echo "[!] infection termination reason: timeout expired"
  elif [[ "${rc}" -eq 125 ]]; then
    termination_reason="timeout_internal_error"
    echo "[!] infection termination reason: timeout internal error"
  elif [[ "${rc}" -eq 126 ]]; then
    termination_reason="command_found_but_not_executable"
    echo "[!] infection termination reason: command found but not executable"
  elif [[ "${rc}" -eq 127 ]]; then
    termination_reason="command_not_found"
    echo "[!] infection termination reason: command not found"
  elif [[ "${rc}" -ge 128 ]]; then
    killed_by_signal=1
    signal_number="$((rc - 128))"
    signal_name="$(kill -l "${signal_number}" 2>/dev/null || echo "UNKNOWN")"
    termination_reason="signal_${signal_number}_${signal_name}"

    echo "[!] infection termination reason: signal ${signal_number} (${signal_name})"

    case "${signal_number}" in
      9)
        echo "[!] rc=${rc}: process was killed by SIGKILL"
        echo "[!] possible causes: detector kill, OOM killer, manual kill, sandbox supervisor"
        ;;
      15)
        echo "[!] rc=${rc}: process was terminated by SIGTERM"
        ;;
      11)
        echo "[!] rc=${rc}: process crashed with SIGSEGV"
        ;;
      6)
        echo "[!] rc=${rc}: process aborted with SIGABRT"
        ;;
    esac
  elif [[ "${rc}" -eq 0 ]]; then
    termination_reason="exited_0_success"
    echo "[*] infection termination reason: normal exit rc=0"
  else
    termination_reason="exited_nonzero_${rc}"
    echo "[!] infection termination reason: application exited with non-zero rc=${rc}"
  fi

  echo "[*] stop detector"

  echo "[*] stop detector"
  if kill -0 "${detector_pid}" 2>/dev/null; then
    sudo kill -INT "${detector_pid}" 2>/dev/null || true
    sleep 2
  fi

  if kill -0 "${detector_pid}" 2>/dev/null; then
    sudo kill -TERM "${detector_pid}" 2>/dev/null || true
    sleep 1
  fi

  wait "${detector_pid}" 2>/dev/null || true

    echo "[*] analyze detector kill reason"

  kill_reason_log="${test_dir}/kill_reason.log"

  python3 - "${detector_log}" "${detector_stdout}" "${rc}" > "${kill_reason_log}" <<'PY' || true
import csv
import os
import re
import sys

csv_path = sys.argv[1]
stdout_path = sys.argv[2]
rc = int(sys.argv[3])

PATTERN_NAMES = {
    1: "ICEFIRE: Scan -> Open -> Read -> Write -> Rename",
    2: "Generic: Read -> Write -> Rename",
    3: "Encrypt -> Delete",
    4: "Open -> Read -> Write -> Open -> Read -> Write",
    5: "Create -> Write -> Encrypt",
    6: "Write -> Rename",
    7: "Open -> Scan -> Create",
    8: "Scan -> Create",
    9: "Scan -> Chmod",
    10: "Scan -> Open -> Encrypt",
    11: "Encrypt -> Write -> Read -> Write -> Rename",
}

EVENT_MASK_NAMES = {
    "O": "Open",
    "C": "Create",
    "D": "Delete",
    "R": "Read",
    "W": "Write",
    "N": "Rename",
    "M": "Mmap",
    "H": "Chmod",
    "E": "Encrypt",
    "G": "Random",
    "L": "Lseek",
    "S": "Scan",
}

NOISE_PATH_RE = re.compile(
    r"(^|/)(kill|pkill)$|cgroup\.kill$",
    re.IGNORECASE,
)

NOISE_COMM_RE = re.compile(
    r"^(kill|pkill|timeout|bash|sudo)$",
    re.IGNORECASE,
)

def first_existing(fieldnames, candidates):
    for c in candidates:
        if c in fieldnames:
            return c
    return None

def as_int(v, default=0):
    try:
        if v is None or v == "":
            return default
        return int(str(v), 0)
    except Exception:
        return default

def summarize_mask(mask_text):
    if not mask_text:
        return ""

    s = str(mask_text)

    if any(ch in s for ch in EVENT_MASK_NAMES):
        names = []
        for ch in s:
            if ch in EVENT_MASK_NAMES:
                names.append(EVENT_MASK_NAMES[ch])
        return ", ".join(names)

    v = as_int(s, 0)
    if v == 0:
        return ""

    ordered = [
        (0, "Open"),
        (1, "Create"),
        (2, "Delete"),
        (3, "Read"),
        (4, "Write"),
        (5, "Rename"),
        (6, "Mmap"),
        (7, "Chmod"),
        (8, "Encrypt"),
        (9, "Random"),
        (10, "Lseek"),
        (11, "Scan"),
    ]

    return ", ".join(name for bit, name in ordered if v & (1 << bit))

def load_relevant_stdout(stdout_path):
    """
    Берём только строки, похожие на явное решение детектора.
    Не берём обычные строки событий процесса `kill`.
    """
    if not os.path.exists(stdout_path):
        return []

    decision_re = re.compile(
        r"\b(ALERT|BLOCK|BLOCKED|KILLING|KILLED|SIGKILL|PATTERN_HIT|DECISION)\b",
        re.IGNORECASE,
    )

    event_line_noise_re = re.compile(
        r"\s+kill\s+(Open|Read|Write|Mmap|Rand|Scan|Lseek|Ren|Crea|Del|Chmod)\s+",
        re.IGNORECASE,
    )

    out = []
    with open(stdout_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if event_line_noise_re.search(line):
                continue
            if decision_re.search(line):
                out.append(line)
    return out

print(f"exit_code={rc}")

if rc >= 128:
    sig = rc - 128
    print(f"terminated_by_signal={sig}")
else:
    sig = None
    print("terminated_by_signal=")

if not os.path.exists(csv_path):
    print(f"detector_csv_missing={csv_path}")
    sys.exit(0)

with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
    reader = csv.DictReader(f)
    fieldnames = reader.fieldnames or []

    if not fieldnames:
        print("detector_csv_has_no_header=1")
        sys.exit(0)

    pid_col = first_existing(fieldnames, ["PID", "pid", "TGID", "tgid"])
    comm_col = first_existing(fieldnames, ["COMM", "comm", "PROCESS", "process"])
    event_col = first_existing(fieldnames, ["EVENT", "EVENT_NAME", "TYPE", "EVENT_TYPE_NAME", "event", "event_name"])
    pattern_col = first_existing(fieldnames, ["PATTERN_ID", "pattern_id", "P_ID", "PatternID"])
    path_col = first_existing(fieldnames, ["FILENAME", "PATH", "path", "filename"])
    bitmap_col = first_existing(fieldnames, ["BITMAP_U32", "bitmap", "EVENT_BITMAP", "event_bitmap"])
    seen_col = first_existing(fieldnames, ["EVENTS_SEEN", "events_seen", "EVENT_SEEN", "event_seen"])
    thresholds_col = first_existing(fieldnames, ["THRESHOLDS", "thresholds", "THRESHOLD_MASK", "threshold_mask"])
    action_col = first_existing(fieldnames, ["ACTION", "action", "DECISION", "decision"])

    rows = list(reader)

interesting = []

for idx, row in enumerate(rows, start=2):
    pattern_id = as_int(row.get(pattern_col), 0) if pattern_col else 0
    action = row.get(action_col, "") if action_col else ""
    path = row.get(path_col, "") if path_col else ""
    comm = row.get(comm_col, "") if comm_col else ""

    if path and NOISE_PATH_RE.search(path):
        continue

    if comm and NOISE_COMM_RE.search(comm) and pattern_id == 0:
        continue

    action_is_decision = bool(re.search(r"\b(KILL|BLOCK|ALERT)\b", action, re.IGNORECASE))

    if pattern_id > 0 or action_is_decision:
        interesting.append((idx, row, pattern_id, action))

stdout_decisions = load_relevant_stdout(stdout_path)

if not interesting:
    if rc >= 128:
        print("detector_decision=not_proven")
        print("note=process ended by signal, but no non-zero pattern_id or explicit detector action was found")
    else:
        print("detector_decision=none")
        print("note=process did not end by signal and no detector decision was found")

    if stdout_decisions:
        print()
        print("[detector-stdout decisions]")
        for line in stdout_decisions[-40:]:
            print("  " + line)

    sys.exit(0)

idx, row, pattern_id, action = interesting[-1]

pid = row.get(pid_col, "") if pid_col else ""
comm = row.get(comm_col, "") if comm_col else ""
event = row.get(event_col, "") if event_col else ""
path = row.get(path_col, "") if path_col else ""
bitmap = row.get(bitmap_col, "") if bitmap_col else ""
seen = row.get(seen_col, "") if seen_col else ""
thresholds = row.get(thresholds_col, "") if thresholds_col else ""

if rc >= 128:
    print("detector_decision=probable")
else:
    print("detector_decision=pattern_seen_but_process_not_killed")

print(f"csv_line={idx}")
print(f"pid={pid}")
print(f"comm={comm}")
print(f"event={event}")
print(f"path={path}")
print(f"pattern_id={pattern_id}")

if pattern_id > 0:
    print(f"pattern_name={PATTERN_NAMES.get(pattern_id, 'UNKNOWN_PATTERN_ID')}")

if bitmap:
    print(f"bitmap={bitmap}")

if seen:
    print(f"events_seen_raw={seen}")
    print(f"events_seen_decoded={summarize_mask(seen)}")

if thresholds:
    print(f"thresholds_raw={thresholds}")
    print(f"thresholds_decoded={summarize_mask(thresholds)}")

if action:
    print(f"action={action}")

print()
print("[last relevant detector rows]")
for idx, row, pattern_id, action in interesting[-10:]:
    pid = row.get(pid_col, "") if pid_col else ""
    comm = row.get(comm_col, "") if comm_col else ""
    event = row.get(event_col, "") if event_col else ""
    path = row.get(path_col, "") if path_col else ""
    seen = row.get(seen_col, "") if seen_col else ""
    print(
        f"line={idx} "
        f"pid={pid} "
        f"comm={comm} "
        f"event={event} "
        f"pattern_id={pattern_id} "
        f"pattern={PATTERN_NAMES.get(pattern_id, '')} "
        f"seen={summarize_mask(seen)} "
        f"path={path}"
    )

if stdout_decisions:
    print()
    print("[detector-stdout decisions]")
    for line in stdout_decisions[-40:]:
        print("  " + line)
PY

  if [[ -s "${kill_reason_log}" ]]; then
    echo "[*] kill/detector reason summary:"
    sed -n '1,80p' "${kill_reason_log}"
  else
    echo "[*] kill/detector reason summary: empty"
  fi

  echo "[*] snapshot after"
  python3 "${FS_SNAP}" \
    --root "${PROTECTED_DIR}" \
    --out "${test_dir}/after.json"

  echo "[*] fs diff"
  python3 "${FS_DIFF}" \
    --before "${test_dir}/before.json" \
    --after "${test_dir}/after.json" \
    --out-json "${test_dir}/diff.json" \
    --out-csv "${test_dir}/diff.csv"

  signal_number_json="null"
  signal_name_json="null"

  if [[ -n "${signal_number}" ]]; then
    signal_number_json="${signal_number}"
    signal_name_json="\"${signal_name}\""
  fi

  cat > "${test_dir}/run_meta.json" <<EOF
{
  "name": "${name}",
  "command": "${cmd}",
  "exit_code": ${rc},
  "termination_reason": "${termination_reason}",
  "signal_number": ${signal_number_json},
  "signal_name": ${signal_name_json},
  "started_ns": ${started_ns},
  "ended_ns": ${ended_ns},
  "duration_ns": $((ended_ns - started_ns)),
  "detector_log": "${detector_log}",
  "detector_stdout": "${detector_stdout}",
  "kill_reason_log": "${kill_reason_log}",
  "diff_json": "${test_dir}/diff.json",
  "diff_csv": "${test_dir}/diff.csv"
}
EOF

  echo "[*] saved: ${test_dir}"

done < "${COMMANDS_FILE}"

echo
echo "[*] all done"
echo "[*] results: ${session_dir}"