#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: run-sim-bwrap <simulator.py> [args...]" >&2
  exit 2
fi

simulator="$1"
shift

case "${simulator}" in
  */*|.*) echo "Simulator name must be a file from /home/vagrant/ransom-test/simulators" >&2; exit 2 ;;
esac

exec bwrap \
  --unshare-all \
  --die-with-parent \
  --new-session \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind /lib64 /lib64 \
  --ro-bind /sbin /sbin \
  --ro-bind /etc /etc \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --setenv PATH /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  --ro-bind /home/vagrant/ransom-test/simulators /simulators \
  --bind /home/vagrant/ransom-test/protected /protected \
  /usr/bin/python3 "/simulators/${simulator}" "$@"
