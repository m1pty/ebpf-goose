sudo tee /usr/local/bin/run-real-bwrap >/dev/null <<'SH'
#!/usr/bin/env bash
set -euo pipefail

sample="$1"
shift || true

case "$sample" in
  */*|.*) echo "Use only sample filename from /home/vagrant/ransom-test/samples" >&2; exit 2 ;;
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
  --ro-bind /home/vagrant/ransom-test/samples /samples \
  --bind /home/vagrant/ransom-test/protected /protected \
  "/samples/$sample" "$@"
SH

sudo chmod 755 /usr/local/bin/run-real-bwrap