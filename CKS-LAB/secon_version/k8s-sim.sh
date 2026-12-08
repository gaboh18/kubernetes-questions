#!/bin/bash
set -euo pipefail
EXAM_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
LAB_DIR=$(cd -- "$EXAM_DIR/.." && pwd)
# All task file arguments resolve from the shared runtime directory.
cd -- "$LAB_DIR"
case "${1:-}" in
    start)
        shift
        if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --exam ]; }; then
            echo "Usage: $0 start" >&2; exit 1
        fi
        command -v helm >/dev/null || { echo "Install Helm before starting the local Cilium exercise." >&2; exit 1; }
        command -v trivy >/dev/null || { echo "Install Trivy before starting Q3: brew install trivy" >&2; exit 1; }
        exec bash "$LAB_DIR/k8s-sim.sh" start --exam
        ;;
    tasks) cat "$EXAM_DIR/EXAM.md" ;;
    doctor) exec bash "$LAB_DIR/k8s-sim.sh" "$@" ;;
    falco-capture|falco-check|image-scan|image-sbom)
        if [ "$1" = image-scan ]; then
            if [ "$#" -ne 2 ] || { [ "$2" != before ] && [ "$2" != after ]; }; then
                echo "Usage: $0 image-scan {before|after}" >&2; exit 1
            fi
        elif [ "$1" = image-sbom ]; then
            [ "$#" -eq 2 ] || { echo "Usage: $0 image-sbom IMAGE" >&2; exit 1; }
        else
            [ "$#" -eq 1 ] || { echo "Usage: $0 $1" >&2; exit 1; }
        fi
        [ "$(cat "$LAB_DIR/.cks-state/mode" 2>/dev/null || true)" = exam ] || {
            echo "No active second mock." >&2; exit 1;
        }
        exec python3 "$EXAM_DIR/exam_mode.py" "$@"
        ;;
    ops-kubectl|ops-worker|docker-host)
        [ "$(cat "$LAB_DIR/.cks-state/mode" 2>/dev/null || true)" = exam ] || {
            echo "No active second mock." >&2; exit 1;
        }
        exec python3 "$EXAM_DIR/ops_lab.py" "$@"
        ;;
    score|time|cleanup|kubectl|ssh)
        [ "$(cat "$LAB_DIR/.cks-state/mode" 2>/dev/null || true)" = exam ] || {
            echo "No active second mock. Start it with ./k8s-sim.sh start." >&2
            exit 1
        }
        exec bash "$LAB_DIR/k8s-sim.sh" "$@"
        ;;
    *) echo "Usage: $0 {start|tasks|image-scan|image-sbom|falco-capture|falco-check|ops-kubectl|ops-worker|docker-host|score|time|doctor|cleanup|kubectl ...|ssh [--node NAME] [command]}"; exit 1 ;;
esac
