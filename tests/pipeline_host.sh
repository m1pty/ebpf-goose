#!/usr/bin/env bash
set -euo pipefail

vagrant destroy -f
vagrant up

vagrant ssh -c '
  cd /opt/ebpf-goose
  bash tests/pipeline_guest.sh /opt/ebpf-goose/tests/infection_commands.txt
'