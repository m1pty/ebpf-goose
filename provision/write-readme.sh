#!/usr/bin/env bash
set -euo pipefail

cat >/home/vagrant/README-EBPF-GOOSE-TESTING.txt <<'TXT'
Isolated eBPF Goose VM

Project:
  /opt/ebpf-goose

Protected fake filesystem:
  /home/vagrant/ransom-test/protected

Fake filesystem generator:
  mock_fs.sh /home/vagrant/ransom-test/protected 5 10 5000 2 5 20 60 3 6 123

Run detector:
  cd /opt/ebpf-goose/src
  sudo python3 detector.py --bpf ./bpf.c --log ./log.csv /home/vagrant/ransom-test/protected

Run simulators directly:
  python3 /home/vagrant/ransom-test/simulators/sim_fast.py /home/vagrant/ransom-test/protected
  python3 /home/vagrant/ransom-test/simulators/sim_low_slow.py /home/vagrant/ransom-test/protected 3
  python3 /home/vagrant/ransom-test/simulators/sim_intermittent.py /home/vagrant/ransom-test/protected 3

Run simulators with bubblewrap isolation:
  run-sim-bwrap sim_fast.py /protected
  run-sim-bwrap sim_low_slow.py /protected 3
  run-sim-bwrap sim_intermittent.py /protected 3

Bubblewrap view:
  /protected  -> writable bind of /home/vagrant/ransom-test/protected
  /simulators -> read-only bind of /home/vagrant/ransom-test/simulators
  /tmp       -> private tmpfs
  network    -> isolated namespace plus guest firewall deny policy

Network:
  Guest firewall blocks INPUT/FORWARD/OUTPUT except loopback and SSH state.
  These should fail:
    ping -c 1 8.8.8.8
    curl https://example.com

Snapshot recommendation:
  Take a VM snapshot immediately after provisioning.
TXT

chown vagrant:vagrant /home/vagrant/README-EBPF-GOOSE-TESTING.txt
