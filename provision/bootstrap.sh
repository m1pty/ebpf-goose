#!/usr/bin/env bash
set -euo pipefail

PROVISION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEST_ROOT="/home/vagrant/ransom-test"
PROTECTED_DIR="${TEST_ROOT}/protected"
OUT_DIR="${TEST_ROOT}/out"
SIM_DIR="${TEST_ROOT}/simulators"

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y \
  build-essential \
  clang \
  llvm \
  make \
  gcc \
  git \
  python3 \
  python3-pip \
  python3-venv \
  python3-bpfcc \
  bpfcc-tools \
  libbpfcc \
  linux-headers-generic \
  linux-tools-generic \
  linux-tools-common \
  strace \
  lsof \
  auditd \
  attr \
  acl \
  jq \
  iproute2 \
  iptables \
  nftables \
  tcpdump \
  ca-certificates \
  bubblewrap \
  zip \
  tree

install -d -o vagrant -g vagrant "${PROTECTED_DIR}" "${OUT_DIR}" "${SIM_DIR}"
install -m 0755 "${PROVISION_DIR}/bin/mock_fs.sh" /usr/local/bin/mock_fs.sh
install -m 0755 "${PROVISION_DIR}/bin/run-sim-bwrap.sh" /usr/local/bin/run-sim-bwrap

install -d -o vagrant -g vagrant "${SIM_DIR}"
cp -a "${PROVISION_DIR}/simulators/." "${SIM_DIR}/"
chmod 0755 "${SIM_DIR}"/*.py
chown -R vagrant:vagrant "${TEST_ROOT}"

rm -rf "${PROTECTED_DIR:?}"/*
sudo -u vagrant /usr/local/bin/mock_fs.sh "${PROTECTED_DIR}" 5 10 5000 2 5 20 60 3 6 123

"${PROVISION_DIR}/firewall.sh"
"${PROVISION_DIR}/write-readme.sh"

echo "[*] Provisioning complete."
echo "[*] Guest firewall is now locked down."
