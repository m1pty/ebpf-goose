# -*- mode: ruby -*-
# vi: set ft=ruby :
#
# Isolated VM for testing Linux ransomware-behavior detector with eBPF/BCC.
#
# Usage:
#   mkdir -p project
#   cp -r <your_project_files> project/
#   vagrant up
#   vagrant ssh
#
# Project directory inside VM:
#   /opt/ebpf-goose
#
# Protected test directory inside VM:
#   /home/vagrant/ransom-test/protected
#
# Important:
# - NAT is used only during provisioning to install packages.
# - At the end of provisioning, guest firewall blocks INPUT/FORWARD/OUTPUT except loopback.
# - Do not run real malware. Use controlled simulators only.

Vagrant.configure("2") do |config|
  config.vm.box = "ubuntu/jammy64"
  config.vm.hostname = "ebpf-goose-isolated"

  config.vm.synced_folder ".", "/opt/ebpf-goose",
    create: true,
    owner: "vagrant",
    group: "vagrant",
    mount_options: ["ro", "dmode=0755", "fmode=0644"]

  config.vm.provider "virtualbox" do |vb|
    vb.name = "ebpf-goose-isolated"
    vb.memory = 6144
    vb.cpus = 4

    vb.customize ["modifyvm", :id, "--clipboard", "disabled"]
    vb.customize ["modifyvm", :id, "--draganddrop", "disabled"]
    vb.customize ["modifyvm", :id, "--audio", "none"]
    vb.customize ["modifyvm", :id, "--usb", "off"]

  end

  config.vm.provision "shell", privileged: true, inline: <<-'SHELL'
    set -eu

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
      docker.io \
      bubblewrap \
      firejail \
      zip \
      tree

    systemctl enable --now docker || true
    usermod -aG docker vagrant || true

    mkdir -p /home/vagrant/ransom-test/protected
    mkdir -p /home/vagrant/ransom-test/out
    mkdir -p /home/vagrant/ransom-test/simulators
    chown -R vagrant:vagrant /home/vagrant/ransom-test

    su - vagrant -c 'for i in $(seq 1 100); do yes "normal text data line" | head -n 2000 > /home/vagrant/ransom-test/protected/text_$i.txt; done'
    su - vagrant -c 'for i in $(seq 1 50); do base64 /dev/urandom | head -c 65536 > /home/vagrant/ransom-test/protected/random_b64_$i.bin; done'

    cat >/home/vagrant/ransom-test/simulators/sim_fast.py <<'PY'
#!/usr/bin/python3
import os
import sys

root = sys.argv[1]

for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue

    with open(path, "rb") as f:
        data = f.read()

    if not data:
        continue

    with open(path, "wb") as f:
        f.write(os.urandom(len(data)))

    os.rename(path, path + ".locked")
PY

    cat >/home/vagrant/ransom-test/simulators/sim_low_slow.py <<'PY'
#!/usr/bin/python3
import os
import sys
import time

root = sys.argv[1]
delay = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0

for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue

    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 8192:
        continue

    with open(path, "wb") as f:
        f.write(os.urandom(len(data)))

    time.sleep(delay)
PY

    cat >/home/vagrant/ransom-test/simulators/sim_intermittent.py <<'PY'
#!/usr/bin/python3
import os
import sys

root = sys.argv[1]
block = 4096
period = int(sys.argv[2]) if len(sys.argv) > 2 else 3

for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        continue

    with open(path, "r+b") as f:
        idx = 0
        while True:
            pos = f.tell()
            data = f.read(block)
            if not data:
                break

            if idx % period == 0:
                f.seek(pos)
                f.write(os.urandom(len(data)))

            idx += 1
PY

    chmod +x /home/vagrant/ransom-test/simulators/*.py
    chown -R vagrant:vagrant /home/vagrant/ransom-test/simulators

    cat >/usr/local/bin/run-sim-bwrap <<'SH'
#!/bin/sh
set -eu

if [ "$#" -lt 1 ]; then
  echo "Usage: run-sim-bwrap <simulator.py> [args...]" >&2
  exit 2
fi

bwrap \
  --unshare-all \
  --die-with-parent \
  --ro-bind /usr /usr \
  --ro-bind /lib /lib \
  --ro-bind /lib64 /lib64 \
  --ro-bind /bin /bin \
  --ro-bind /sbin /sbin \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --ro-bind /home/vagrant/ransom-test/simulators /simulators \
  --bind /home/vagrant/ransom-test/protected /protected \
  /usr/bin/python3 "/simulators/$@"
SH
    chmod +x /usr/local/bin/run-sim-bwrap

    cat >/usr/local/bin/run-sim-docker <<'SH'
#!/bin/sh
set -eu

if [ "$#" -lt 1 ]; then
  echo "Usage: run-sim-docker <simulator.py> [args...]" >&2
  exit 2
fi

docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 128 \
  --memory 512m \
  --cpus 1 \
  -v /home/vagrant/ransom-test/protected:/protected:rw \
  -v /home/vagrant/ransom-test/simulators:/simulators:ro \
  python:3.11-slim \
  python3 "/simulators/$@"
SH
    chmod +x /usr/local/bin/run-sim-docker

    iptables -F
    iptables -X

    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT DROP

    # loopback
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT

    # allow established connections
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # allow SSH (port 22)
    iptables -A INPUT -p tcp --dport 22 -j ACCEPT
    iptables -A OUTPUT -p tcp --sport 22 -j ACCEPT

    mkdir -p /etc/iptables
    iptables-save >/etc/iptables/rules.v4

    cat >/etc/systemd/system/iptables-restore-ebpf-goose.service <<'UNIT'
[Unit]
Description=Restore isolated firewall rules for eBPF Goose test VM
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c '/sbin/iptables-restore < /etc/iptables/rules.v4'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT

    systemctl daemon-reload
    systemctl enable iptables-restore-ebpf-goose.service

    cat >/home/vagrant/README-EBPF-GOOSE-TESTING.txt <<'TXT'
Isolated eBPF Goose VM

Project:
  /opt/ebpf-goose

Protected test directory:
  /home/vagrant/ransom-test/protected

Run detector:
  cd /opt/ebpf-goose
  sudo ./detector.py --bpf ./bpf.c --log ./log.csv /home/vagrant/ransom-test/protected

Run simulators directly:
  python3 /home/vagrant/ransom-test/simulators/sim_fast.py /home/vagrant/ransom-test/protected
  python3 /home/vagrant/ransom-test/simulators/sim_low_slow.py /home/vagrant/ransom-test/protected 3
  python3 /home/vagrant/ransom-test/simulators/sim_intermittent.py /home/vagrant/ransom-test/protected 3

Run simulator with bubblewrap:
  run-sim-bwrap sim_fast.py /protected

Run simulator with Docker:
  run-sim-docker sim_fast.py /protected

Network:
  Guest firewall blocks INPUT/FORWARD/OUTPUT except loopback.
  These should fail:
    ping -c 1 8.8.8.8
    curl https://example.com

Snapshot recommendation:
  Take a VM snapshot immediately after provisioning.
TXT

    chown vagrant:vagrant /home/vagrant/README-EBPF-GOOSE-TESTING.txt

    echo "[*] Provisioning complete."
    echo "[*] Guest firewall is now locked down."
  SHELL

  config.vm.post_up_message = <<-MSG
VM is provisioned.

Inside VM:
  cd /opt/ebpf-goose
  sudo ./detector.py --bpf ./bpf.c --log ./log.csv /home/vagrant/ransom-test/protected

Simulators:
  python3 /home/vagrant/ransom-test/simulators/sim_fast.py /home/vagrant/ransom-test/protected
  python3 /home/vagrant/ransom-test/simulators/sim_low_slow.py /home/vagrant/ransom-test/protected 3
  python3 /home/vagrant/ransom-test/simulators/sim_intermittent.py /home/vagrant/ransom-test/protected 3

Extra isolation:
  run-sim-bwrap sim_fast.py /protected
  run-sim-docker sim_fast.py /protected

Network is blocked inside the guest after provisioning.
  MSG
end