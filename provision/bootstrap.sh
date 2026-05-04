#!/usr/bin/env bash
set -euo pipefail

PROVISION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEST_ROOT="/home/vagrant/ransom-test"
PROTECTED_DIR="${TEST_ROOT}/protected"
OUT_DIR="${TEST_ROOT}/out"
SIM_DIR="${TEST_ROOT}/simulators"

export DEBIAN_FRONTEND=noninteractive

# apt-get update
# apt-get install -y \
#   build-essential \
#   clang \
#   llvm \
#   make \
#   gcc \
#   git \
#   python3 \
#   python3-pip \
#   python3-venv \
#   python3-bpfcc \
#   bpfcc-tools \
#   libbpfcc \
#   linux-headers-generic \
#   linux-tools-generic \
#   linux-tools-common \
#   strace \
#   lsof \
#   auditd \
#   attr \
#   acl \
#   jq \
#   iproute2 \
#   iptables \
#   nftables \
#   tcpdump \
#   ca-certificates \
#   bubblewrap \
#   zip \
#   tree \
#   sysstat \
#   unzip \
#   p7zip-full


mkdir -p /tmp/ransom-real-run
chmod 777 /tmp/ransom-real-run

install -d -o vagrant -g vagrant "${PROTECTED_DIR}" "${OUT_DIR}" "${SIM_DIR}"
install -m 0755 "${PROVISION_DIR}/bin/mock_fs.sh" /usr/local/bin/mock_fs.sh
install -m 0755 "${PROVISION_DIR}/bin/run-sim-bwrap.sh" /usr/local/bin/run-sim-bwrap
install -m 0755 "${PROVISION_DIR}/bin/run-real-bwrap.sh" /usr/local/bin/run-real-bwrap
chmod +x "${PROVISION_DIR}/bin/run-real-bwrap.sh"

command -v bwrap >/dev/null 2>&1 || {
  echo "[-] bubblewrap is not installed" >&2
  exit 1
}

install -d -o vagrant -g vagrant "${SIM_DIR}"
cp -a "${PROVISION_DIR}/simulators/." "${SIM_DIR}/"
chmod 0755 "${SIM_DIR}"/*.py
chown -R vagrant:vagrant "${TEST_ROOT}"

if command -v gcc >/dev/null 2>&1 && [[ -f /opt/ebpf-goose/src/decoy_placer.c ]]; then
  gcc -O2 -Wall -Wextra -o /usr/local/bin/decoy_placer /opt/ebpf-goose/src/decoy_placer.c
  chmod 0755 /usr/local/bin/decoy_placer
else
  echo "[!] decoy_placer was not built during provisioning; pipeline_guest.sh will try to build it before tests" >&2
fi

rm -rf "${PROTECTED_DIR:?}"/*
sudo -u vagrant /usr/local/bin/mock_fs.sh "${PROTECTED_DIR}" 3 5 1500 1 3 8 20 2 3 123

"${PROVISION_DIR}/firewall.sh"

sudo mkdir -p /etc/decoy_placer
sudo tee /etc/decoy_placer/decoy_config.json >/dev/null <<'EOF'
{
  "ATTR_KEY": "trusted.decoy",
  "ATTR_VALUE": "honeypot_file",
  "TOUCH_ATTR_KEY": "trusted.decoy_touch",
  "TOUCH_ATTR_VALUE": "1"
}
EOF

sudo chown -R root:root /etc/decoy_placer
sudo chmod 755 /etc/decoy_placer
sudo chmod 644 /etc/decoy_placer/decoy_config.json

echo "[*] Provisioning complete."
echo "[*] Guest firewall is now locked down."
