#!/usr/bin/env bash
set -euo pipefail

on_error() {
  local rc=$?
  echo >&2
  echo "========== PIPELINE FATAL ERROR ==========" >&2
  echo "exit code : ${rc}" >&2
  echo "line      : ${BASH_LINENO[0]}" >&2
  echo "command   : ${BASH_COMMAND}" >&2
  echo "==========================================" >&2
  exit "${rc}"
}

trap on_error ERR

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
NGRAM_STATS="${TESTS_DIR}/ngram_stats.py"

BPF_FILE="${SRC_DIR}/bpf.c"
DETECTOR="${SRC_DIR}/detector.py"
DECOY_PLACER_SRC="${SRC_DIR}/decoy_placer.c"
DECOY_PLACER_BIN="${DECOY_PLACER_BIN:-/usr/local/bin/decoy_placer}"
DECOY_CONFIG="${DECOY_CONFIG:-/etc/decoy_placer/decoy_config.json}"

dump_detector_logs() {
  local test_dir_arg="${1}"
  local detector_pid_arg="${2:-}"

  echo "========== detector diagnostics ==========" >&2
  echo "test_dir: ${test_dir_arg}" >&2
  echo "detector_pid: ${detector_pid_arg}" >&2

  if [[ -n "${detector_pid_arg}" ]]; then
    echo "---------- detector process ----------" >&2
    ps -p "${detector_pid_arg}" -o pid,ppid,stat,cmd >&2 2>/dev/null || true
  fi

  echo "---------- files ----------" >&2
  ls -lah "${test_dir_arg}" >&2 2>/dev/null || true

  echo "---------- detector.stdout.log ----------" >&2
  cat "${test_dir_arg}/detector.stdout.log" >&2 2>/dev/null || true

  echo "---------- detector.stderr.log ----------" >&2
  cat "${test_dir_arg}/detector.stderr.log" >&2 2>/dev/null || true

  echo "---------- detector.csv ----------" >&2
  ls -lah "${test_dir_arg}/detector.csv" >&2 2>/dev/null || true
  head -n 20 "${test_dir_arg}/detector.csv" >&2 2>/dev/null || true

  echo "---------- decoy_placer.stdout.log ----------" >&2
  cat "${test_dir_arg}/decoy_placer.stdout.log" >&2 2>/dev/null || true

  echo "---------- decoy_placer.stderr.log ----------" >&2
  cat "${test_dir_arg}/decoy_placer.stderr.log" >&2 2>/dev/null || true

  echo "---------- decoys.list ----------" >&2
  ls -lah "${test_dir_arg}/decoys.list" >&2 2>/dev/null || true
  head -n 20 "${test_dir_arg}/decoys.list" >&2 2>/dev/null || true

  echo "==========================================" >&2
}

ensure_decoy_placer() {
  if [[ -x "${DECOY_PLACER_BIN}" ]]; then
    return 0
  fi

  if [[ ! -f "${DECOY_PLACER_SRC}" ]]; then
    echo "[-] decoy_placer source not found: ${DECOY_PLACER_SRC}" >&2
    exit 1
  fi

  if ! command -v gcc >/dev/null 2>&1; then
    echo "[-] gcc is required to build decoy_placer" >&2
    exit 1
  fi

  echo "[DECOY] building decoy_placer -> ${DECOY_PLACER_BIN}"
  sudo gcc -O2 -Wall -Wextra -o "${DECOY_PLACER_BIN}" "${DECOY_PLACER_SRC}"
  sudo chmod 0755 "${DECOY_PLACER_BIN}"
}

generate_decoys_for_test() {
  local root_dir="$1"
  local out_dir="$2"

  ensure_decoy_placer

  if [[ ! -f "${DECOY_CONFIG}" ]]; then
    echo "[-] decoy config not found: ${DECOY_CONFIG}" >&2
    exit 1
  fi

  echo "[DECOY] generating decoy files before infection..."
  (
    cd "${out_dir}"
    printf '\n' | sudo "${DECOY_PLACER_BIN}" --config "${DECOY_CONFIG}" "${root_dir}" \
      >"${out_dir}/decoy_placer.stdout.log" \
      2>"${out_dir}/decoy_placer.stderr.log"
  )

  echo "[DECOY] decoy generation finished"
}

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

  echo "[MOCK-FS] recreating pseudo-FS..."
  sudo rm -rf "${PROTECTED_DIR:?}"/*
  sudo -u vagrant "${MOCK_FS}" "${PROTECTED_DIR}" 3 5 1500 1 3 8 20 2 3 123

  generate_decoys_for_test "${PROTECTED_DIR}" "${test_dir}"

  echo "[FS-UTILS] snapshoting before..."
  python3 "${FS_SNAP}" \
    --root "${PROTECTED_DIR}" \
    --out "${test_dir}/before.json"

  echo "[DETECTOR] STARTING DETECTOR..."
  detector_log="${test_dir}/detector.csv"
  detector_stdout="${test_dir}/detector.stdout.log"
  detector_stderr="${test_dir}/detector.stderr.log"
  decoy_list="${test_dir}/decoys.list"

  : > "${detector_stdout}"
  : > "${detector_stderr}"

  cd "${test_dir}"

  echo "[DEBUG] detector command:"
  echo "sudo env PYTHONUNBUFFERED=1 python3 -u ${DETECTOR} --bpf ${BPF_FILE} --log ${detector_log} --decoy-list-out ${decoy_list} ${PROTECTED_DIR}"

  setsid sudo env PYTHONUNBUFFERED=1 python3 -u "${DETECTOR}" \
    --bpf "${BPF_FILE}" \
    --log "${detector_log}" \
    --decoy-list-out "${decoy_list}" \
    "${PROTECTED_DIR}" \
    >"${detector_stdout}" \
    2>"${detector_stderr}" \
    </dev/null &

  detector_pid="$!"
  detector_pgid="$(ps -o pgid= -p "${detector_pid}" | tr -d ' ')"
  self_pgid="$(ps -o pgid= -p "$$" | tr -d ' ')"

  if [[ -z "${detector_pgid}" || "${detector_pgid}" == "${self_pgid}" ]]; then
    echo "[-] unsafe detector process group: detector_pgid=${detector_pgid}, self_pgid=${self_pgid}" >&2
    sudo kill -TERM "${detector_pid}" 2>/dev/null || true
    exit 1
  fi

  echo "[TESTING] waiting 4 detector readiness..."

  detector_ready=0
  for _ in $(seq 1 180); do
    if grep -q "\[DETECTOR\] DETECTOR_READY" "${detector_stdout}" 2>/dev/null; then
      detector_ready=1
      break
    fi

    if ! kill -0 "${detector_pid}" 2>/dev/null; then
      set +e
      wait "${detector_pid}"
      detector_rc=$?
      set -e

      echo "[-] detector exited before readiness" >&2
      echo "[DEBUG] detector exit code: ${detector_rc}" >&2

      dump_detector_logs "${test_dir}" "${detector_pid}"
      exit 1
    fi

    sleep 0.5
  done

  if [[ "${detector_ready}" -ne 1 ]]; then
    echo "[-] detector did not become ready" >&2
    dump_detector_logs "${test_dir}" "${detector_pid}"

    sudo kill -TERM "${detector_pid}" 2>/dev/null || true
    sleep 1
    sudo kill -KILL "${detector_pid}" 2>/dev/null || true
    wait "${detector_pid}" 2>/dev/null || true

    exit 1
  fi

  sleep 2

  echo "[TESTING] detector ready"
  echo "[TESTING] run infection command"

  infection_start_ns="$(date +%s%N)"
  infection_start_iso="$(date --iso-8601=ns)"

  echo "${infection_start_ns}" > "${test_dir}/infection_start.ns"
  echo "${infection_start_iso}" > "${test_dir}/infection_start.iso"

  started_ns="$(date +%s%N)"

  set +e
  trap - ERR

  timeout --preserve-status 180s bash -lc "${cmd}" \
    >"${test_dir}/infection.stdout.log" \
    2>"${test_dir}/infection.stderr.log" \
    </dev/null

  rc="$?"

  trap on_error ERR
  set -e

  ended_ns="$(date +%s%N)"

  infection_end_ns="$(date +%s%N)"
  infection_end_iso="$(date --iso-8601=ns)"

  echo "${infection_end_ns}" > "${test_dir}/infection_end.ns"
  echo "${infection_end_iso}" > "${test_dir}/infection_end.iso"

  runtime_ms=$(( (infection_end_ns - infection_start_ns) / 1000000 ))
  runtime_sec="$(awk "BEGIN { printf \"%.3f\", ${runtime_ms}/1000 }")"

  echo "${runtime_ms}" > "${test_dir}/infection_runtime_ms.txt"
  echo "${runtime_sec}" > "${test_dir}/infection_runtime_sec.txt"
  echo "[METRIC] infection_runtime_sec=${runtime_sec}"

    echo "[TESTING] infection finished: rc=${rc}"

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

  echo "[TESTING] stop detector"

  if kill -0 "${detector_pid}" 2>/dev/null; then
    sudo kill -INT "${detector_pid}" 2>/dev/null || true
    sleep 2
  fi

  if kill -0 "${detector_pid}" 2>/dev/null; then
    sudo kill -TERM "${detector_pid}" 2>/dev/null || true
    sleep 1
  fi

  if kill -0 "${detector_pid}" 2>/dev/null; then
    sudo kill -KILL "${detector_pid}" 2>/dev/null || true
  fi

  wait "${detector_pid}" 2>/dev/null || true

    echo "[TESTING] analyze detector kill reason..."

  kill_reason_log="${test_dir}/kill_reason.log"

  python3 - "${detector_log}" "${detector_stdout}" "${detector_stderr}" "${rc}" > "${kill_reason_log}" <<'PY' || true
import csv
import os
import re
import sys

csv_path = sys.argv[1]
stdout_path = sys.argv[2]
stderr_path = sys.argv[3]
rc = int(sys.argv[4])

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

def load_relevant_detector_lines(*paths):
    decision_re = re.compile(
        r"^\s*\[(ALERT|BLOCK|BLOCKED|KILLING|KILLED|PATTERN_HIT|DECISION|LOW-SLOW)\]\s+",
        re.IGNORECASE,
    )

    out = []

    for path in paths:
        if not path or not os.path.exists(path):
            continue

        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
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

stdout_decisions = load_relevant_detector_lines(stdout_path, stderr_path)

stdout_kill_re = re.compile(
    r"\[(ALERT|BLOCK|BLOCKED|KILLING|KILLED|DECISION)\].*"
    r"(\bkilled\s+pid=\d+|\baction=kill\b|\bkill\b|\bSIGKILL\b)",
    re.IGNORECASE,
)

stdout_pattern_re = re.compile(
    r"^\s*\[(ALERT|PATTERN_HIT|DECISION)\].*"
    r"(\bpattern=P?\d+\b|\bpattern_id=\d+\b)",
    re.IGNORECASE,
)

stdout_has_kill = any(stdout_kill_re.search(line) for line in stdout_decisions)
stdout_has_pattern = any(stdout_pattern_re.search(line) for line in stdout_decisions)

if not interesting:
    if stdout_has_kill:
        print("detector_decision=proven")
        if rc >= 128:
            print("note=process ended by signal and detector logs contain explicit kill decision")
        else:
            print("note=detector logs contain explicit kill decision, but wrapper exit code did not reflect signal termination")
    elif stdout_has_pattern:
        print("detector_decision=pattern_seen")
        if rc >= 128:
            print("note=process ended by signal and detector logs contain explicit pattern decision")
        else:
            print("note=detector logs contain explicit pattern decision, but wrapper exit code did not reflect signal termination")
    elif rc >= 128:
        print("detector_decision=not_proven")
        print("note=process ended by signal, but no non-zero pattern_id or explicit detector action was found")
    else:
        print("detector_decision=none")
        print("note=process did not end by signal and no detector decision was found")

    if stdout_decisions:
        print()
        print("[detector decisions]")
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

if stdout_has_kill:
    print("detector_decision=proven")
elif rc >= 128:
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

  echo "[*] ngram analysis"
  ngram_log="${test_dir}/ngrams.txt"

  if [[ -f "${NGRAM_STATS}" ]]; then
    {
      echo "name=${name}"
      echo "detector_log=${detector_log}"
      echo

      echo "== all compressed ngrams under /protected =="
      python3 "${NGRAM_STATS}" \
        "${detector_log}" \
        --root /protected \
        --min-n 3 \
        --max-n 8 \
        --top 40

    } > "${ngram_log}" 2>&1 || true

    echo "[*] ngrams saved: ${ngram_log}"
    sed -n '1,80p' "${ngram_log}" || true
  else
    echo "[!] ngram_stats.py not found: ${NGRAM_STATS}"
  fi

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
  "detector_stderr": "${detector_stderr}",
  "kill_reason_log": "${kill_reason_log}",
  "ngram_log": "${ngram_log}",
  "diff_json": "${test_dir}/diff.json",
  "diff_csv": "${test_dir}/diff.csv"
}
EOF

  echo "[TESTING] saved: ${test_dir}"

done < "${COMMANDS_FILE}"

echo
echo "[TESTING] ALL TEST DONE"
echo "[TESTING] results has been put in: ${session_dir}"