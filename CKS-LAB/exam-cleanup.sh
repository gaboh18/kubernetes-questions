#!/bin/bash
set -euo pipefail
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lab-common.sh"
lock_lab
delete_owned_lab
if [ -f "$STATE_DIR/ops/state.json" ]; then
    python3 "$LAB_DIR/secon_version/ops_lab.py" cleanup
fi
echo "Cleanup complete. Other profiles and Kubernetes configuration directories are preserved."
