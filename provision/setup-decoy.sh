#!/usr/bin/env bash
set -e

CONF_DIR="/etc/decoy_placer"
CONF_FILE="$CONF_DIR/decoy_config.json"

sudo mkdir -p "$CONF_DIR"

sudo tee "$CONF_FILE" > /dev/null <<EOF
{
  "decoy_dirs": [
    "/home/vagrant/ransom-test/protected"
  ],
  "extensions": [
    ".docx", ".pdf", ".txt"
  ],
  "file_size": 1024
}
EOF

sudo chmod 644 "$CONF_FILE"