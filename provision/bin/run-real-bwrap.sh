#!/usr/bin/env bash
set -euo pipefail

SAMPLES_DIR="/opt/ebpf-goose/ransomware_samples"
PROTECTED_DIR="/home/vagrant/ransom-test/protected"
WORK_DIR="/tmp/ransom-real-run"

if [[ $# -lt 1 ]]; then
  echo "usage: run-real-bwrap <sample.elf|/path/to/sample> [args...]" >&2
  exit 2
fi

sample="$1"
shift

case "${sample}" in
  /*) sample_path="${sample}" ;;
  */*) sample_path="$(realpath "${sample}")" ;;
  *) sample_path="${SAMPLES_DIR}/${sample}" ;;
esac

if [[ ! -f "${sample_path}" ]]; then
  echo "sample not found: ${sample_path}" >&2
  exit 127
fi

mkdir -p "${WORK_DIR}"
tmp_sample="${WORK_DIR}/$(basename "${sample_path}")"

cp -f "${sample_path}" "${tmp_sample}"
chmod 0755 "${tmp_sample}"

exec bwrap \
  --die-with-parent \
  --unshare-all \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind /lib64 /lib64 \
  --ro-bind /etc /etc \
  --ro-bind "${WORK_DIR}" "${WORK_DIR}" \
  --bind "${PROTECTED_DIR}" /protected \
  --setenv HOME /tmp \
  --setenv TMPDIR /tmp \
  --chdir /tmp \
  -- "${tmp_sample}" "$@"