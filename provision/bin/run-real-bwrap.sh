#!/usr/bin/env bash
set -euo pipefail

SAMPLES_DIR="${SAMPLES_DIR:-/opt/ebpf-goose/ransomware_samples}"
PROTECTED_DIR="${PROTECTED_DIR:-/home/vagrant/ransom-test/protected}"
BASE_WORK_DIR="${BASE_WORK_DIR:-/tmp/ransom-real-run}"
ZIP_PASSWORD="${ZIP_PASSWORD:-infected}"

usage() {
  cat >&2 <<'EOF'
usage:
  run-real-bwrap <sample.elf|sample.zip|/path/to/sample> [--] [malware args...]

examples:
  run-real-bwrap gunra.zip /protected
  run-real-bwrap qilin.zip -- --path /protected
  run-real-bwrap bert.zip -- -p /protected
  run-real-bwrap sample.elf -- /protected

environment:
  SAMPLES_DIR     default: /opt/ebpf-goose/ransomware_samples
  PROTECTED_DIR   default: /home/vagrant/ransom-test/protected
  BASE_WORK_DIR   default: /tmp/ransom-real-run
  ZIP_PASSWORD    default: infected
EOF
}

on_error() {
  local rc=$?
  echo >&2
  echo "========== run-real-bwrap error ==========" >&2
  echo "exit code : ${rc}" >&2
  echo "line      : ${BASH_LINENO[0]}" >&2
  echo "command   : ${BASH_COMMAND}" >&2
  echo "==========================================" >&2
  exit "${rc}"
}

trap on_error ERR

if [[ $# -lt 1 ]]; then
  usage
  exit 2
fi

sample="$1"
shift

# Optional separator:
#   run-real-bwrap sample.zip -- --path /protected
if [[ "${1:-}" == "--" ]]; then
  shift
fi

malware_args=( "$@" )

case "${sample}" in
  /*)
    sample_path="${sample}"
    ;;
  */*)
    sample_path="$(realpath -m "${sample}")"
    ;;
  *)
    sample_path="${SAMPLES_DIR}/${sample}"
    ;;
esac

if [[ ! -f "${sample_path}" ]]; then
  echo "[ERROR] sample not found: ${sample_path}" >&2
  exit 127
fi

if [[ ! -d "${PROTECTED_DIR}" ]]; then
  echo "[ERROR] protected directory not found: ${PROTECTED_DIR}" >&2
  exit 127
fi

if ! command -v bwrap >/dev/null 2>&1; then
  echo "[ERROR] bubblewrap not found; install package: bubblewrap" >&2
  exit 126
fi

if ! command -v file >/dev/null 2>&1; then
  echo "[ERROR] file utility not found; install package: file" >&2
  exit 126
fi

mkdir -p "${BASE_WORK_DIR}" 2>/dev/null || {
  echo "[ERROR] cannot create BASE_WORK_DIR: ${BASE_WORK_DIR}" >&2
  exit 126
}

# Не делаем обязательный chmod: в некоторых namespace это даёт Operation not permitted.
chmod 0777 "${BASE_WORK_DIR}" 2>/dev/null || true

work_dir="$(mktemp -d "${BASE_WORK_DIR}/run.XXXXXX")"
unpack_dir="${work_dir}/unpacked"
payload_dir="${work_dir}/payload"

cleanup() {
  rm -rf "${work_dir}" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

mkdir -p "${unpack_dir}" "${payload_dir}"

echo "[run-real-bwrap] sample: ${sample_path}" >&2
echo "[run-real-bwrap] protected: ${PROTECTED_DIR}" >&2
echo "[run-real-bwrap] work_dir: ${work_dir}" >&2

find_first_elf() {
  local root="$1"

  find "${root}" -type f -print0 \
    | while IFS= read -r -d '' f; do
        if file -b "$f" 2>/dev/null | grep -qiE 'ELF .* executable|ELF .* shared object'; then
          printf '%s\n' "$f"
          break
        fi
      done
}

case "${sample_path}" in
  *.zip|*.ZIP)
    if ! command -v 7z >/dev/null 2>&1; then
      echo "[ERROR] 7z not found; install package: p7zip-full" >&2
      exit 126
    fi

    echo "[run-real-bwrap] unpacking zip archive" >&2

    if ! 7z x -y -p"${ZIP_PASSWORD}" "${sample_path}" -o"${unpack_dir}" >/dev/null; then
      echo "[WARN] failed to unpack with configured ZIP_PASSWORD; retrying without password" >&2
      7z x -y "${sample_path}" -o"${unpack_dir}" >/dev/null
    fi

    elf_path="$(find_first_elf "${unpack_dir}")"

    if [[ -z "${elf_path}" || ! -f "${elf_path}" ]]; then
      echo "[ERROR] no ELF found in archive: ${sample_path}" >&2
      echo "[DEBUG] archive contents:" >&2
      find "${unpack_dir}" -maxdepth 5 -type f -printf '  %p\n' >&2 || true
      exit 127
    fi
    ;;
  *)
    if file -b "${sample_path}" 2>/dev/null | grep -qiE 'ELF .* executable|ELF .* shared object'; then
      elf_path="${sample_path}"
    else
      echo "[ERROR] sample is not an ELF and not a supported archive: ${sample_path}" >&2
      echo "[DEBUG] file type: $(file -b "${sample_path}" 2>/dev/null || true)" >&2
      exit 126
    fi
    ;;
esac

payload_name="$(basename "${elf_path}")"

# Убираем потенциально неудобные символы из имени внутри sandbox.
payload_name="${payload_name// /_}"
payload_name="${payload_name//[$'\t\r\n']/}"

if [[ -z "${payload_name}" ]]; then
  payload_name="sample.elf"
fi

sandbox_payload_host="${payload_dir}/${payload_name}"
cp -f "${elf_path}" "${sandbox_payload_host}"
chmod 0755 "${sandbox_payload_host}" 2>/dev/null || true

echo "[run-real-bwrap] selected ELF: ${elf_path}" >&2
echo "[run-real-bwrap] sandbox ELF: /work/${payload_name}" >&2

if [[ "${#malware_args[@]}" -gt 0 ]]; then
  printf '[run-real-bwrap] malware args:' >&2
  printf ' <%s>' "${malware_args[@]}" >&2
  printf '\n' >&2
else
  echo "[run-real-bwrap] malware args: <none>" >&2
fi

sandbox_cwd="${work_dir}/cwd"
mkdir -p "${sandbox_cwd}"

exec bwrap \
  --die-with-parent \
  --unshare-all \
  --new-session \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind /lib64 /lib64 \
  --ro-bind /etc /etc \
  --ro-bind "${payload_dir}" /work \
  --bind "${sandbox_cwd}" /cwd \
  --bind "${PROTECTED_DIR}" /protected \
  --setenv HOME /tmp \
  --setenv TMPDIR /tmp \
  --chdir /cwd \
  -- \
  "/work/${payload_name}" "${malware_args[@]}"