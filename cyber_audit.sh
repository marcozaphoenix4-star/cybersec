#!/usr/bin/env bash
# Security Audit Orchestrator (macOS / Linux):
# 1) Network, Gateway & DNS snapshot
# 2) Loopback local socket verification (lsof/ss)
# 3) Multi-format Python + Nmap reconnaissance (recon.py)
# 4) grep/sed/awk severity triage
# 5) Report permission hardening (chmod 600) & process audit

set -euo pipefail

usage() {
    cat <<EOF
Usage: ./$(basename "$0") [OPTIONS] <TARGET>

Arguments:
  TARGET               IPv4/IPv6 address, CIDR range, or hostname

Options:
  -p <ports>           Comma-separated ports/ranges (e.g. 21,22,80-85,3389)
  -f <format>          Report formats: txt, json, html, all (default: all)
  -t <timeout>         Connect timeout in seconds (default: 0.8)
  -b <baseline.json>   Previous JSON report for baseline port diffing
  -o <out_dir>         Output directory for reports (default: ./reports)
  -h, --help           Show this help message
EOF
}

PORTS=""
FORMAT="all"
TIMEOUT="0.8"
BASELINE=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$SCRIPT_DIR/reports"

while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|--ports)
            PORTS="$2"; shift 2 ;;
        -f|--format)
            FORMAT="$2"; shift 2 ;;
        -t|--timeout)
            TIMEOUT="$2"; shift 2 ;;
        -b|--baseline)
            BASELINE="$2"; shift 2 ;;
        -o|--out-dir)
            OUT_DIR="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        -*)
            echo "Unknown option: $1" >&2; usage; exit 1 ;;
        *)
            TARGET="$1"; shift ;;
    esac
done

if [[ -z "${TARGET:-}" ]]; then
    usage
    exit 1
fi

mkdir -p "$OUT_DIR"

echo "=== [1/5] Network, Gateway & DNS Snapshot ==="
if command -v ifconfig >/dev/null 2>&1; then
    ifconfig | grep -E "^[a-zA-Z0-9]+:|inet " | sed 's/^/  /' | head -n 12
    route -n get default 2>/dev/null | grep -E "gateway:|interface:" | sed 's/^/  /' || true
elif command -v ip >/dev/null 2>&1; then
    ip -brief addr | sed 's/^/  /'
    ip route show default 2>/dev/null | sed 's/^/  /' || true
fi
grep -E "^nameserver" /etc/resolv.conf 2>/dev/null | sed 's/^/  DNS: /' || true

if [[ "$TARGET" == "127.0.0.1" || "$TARGET" == "localhost" || "$TARGET" == "::1" ]]; then
    echo ""
    echo "=== [2/5] Local Listening Socket Snapshot ==="
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR==1 || /127\.0\.0\.1|localhost|\*/' | head -n 12 | sed 's/^/  /' || true
    elif command -v ss >/dev/null 2>&1; then
        ss -tuln 2>/dev/null | head -n 12 | sed 's/^/  /' || true
    fi
else
    echo ""
    echo "=== [2/5] Local Listening Socket Snapshot (skipped for remote target) ==="
fi

echo ""
echo "=== [3/5] Running Python + Nmap Recon Scan ==="
CMD=(python3 "$SCRIPT_DIR/recon.py" "$TARGET" -f "$FORMAT" -t "$TIMEOUT" -o "$OUT_DIR")
[[ -n "$PORTS" ]] && CMD+=(-p "$PORTS")
[[ -n "$BASELINE" ]] && CMD+=(-b "$BASELINE")
"${CMD[@]}"

LATEST_TXT=$(ls -t "$OUT_DIR"/recon_*.txt 2>/dev/null | head -n 1 || true)
if [[ -n "$LATEST_TXT" ]]; then
    echo ""
    echo "=== [4/5] Severity Triage (grep / sed / awk) ==="
    if grep -qE "\[(CRITICAL|HIGH|MEDIUM)\]|\[!\][[:space:]]*RISKY" "$LATEST_TXT"; then
        grep -E "\((CRITICAL|HIGH|MEDIUM)\)" "$LATEST_TXT" | sed 's/^[[:space:]]*/  ALERT -> /'
    else
        echo "  No MEDIUM/HIGH/CRITICAL ports flagged in report."
    fi
fi

echo ""
echo "=== [5/5] Securing Report Permissions & Process Audit ==="
for rep in "$OUT_DIR"/recon_*; do
    [[ -f "$rep" ]] || continue
    chmod 600 "$rep"
done
ls -lh "$OUT_DIR"/recon_* 2>/dev/null | tail -n 5 | sed 's/^/  /' || true
ps -eo pid,comm 2>/dev/null | grep -E "python|nmap" | head -n 5 | sed 's/^/  PROC: /' || true
