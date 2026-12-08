#!/bin/bash
# Configure editors only in the verified lab profile.
set -euo pipefail
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lab-common.sh"
require_lab
configure_editor() {
    echo "Configuring Vim on $1..."
    node --node "$1" 'set -eu
if ! command -v vim >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 || { echo "Vim is missing and apt-get is unavailable." >&2; exit 1; }
    sudo apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=10 -o Acquire::https::Timeout=10 -o APT::Update::Error-Mode=any update -qq
    sudo env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=0 -o Acquire::http::Timeout=10 -o Acquire::https::Timeout=10 install -y --no-install-recommends vim
fi
printf "export EDITOR=vim\nexport VISUAL=vim\nexport KUBE_EDITOR=vim\n" | sudo tee /etc/profile.d/cks-lab-editor.sh >/dev/null
command -v vim' || echo "Warning: Vim setup failed on $1. Continuing with lab initialization." >&2
}
configure_editor cks-lab
if [ "$(cat "$STATE_DIR/mode" 2>/dev/null || true)" = exam ]; then
    configure_editor cks-lab-m02
fi
