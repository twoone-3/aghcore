#!/system/bin/sh
# Run on a rooted Android device: sh tests/device-benchmark.sh
# Prints rough timings for the hot control-plane commands.
set -u

AGHCTL="${AGHCTL:-/data/adb/aghcore/bin/aghctl}"

run_bench() {
  label="$1"
  shift
  echo "== $label =="
  time "$@" >/dev/null 2>&1
}

if [ ! -x "$AGHCTL" ]; then
  echo "aghctl not found: $AGHCTL" >&2
  exit 1
fi

run_bench "status --json" "$AGHCTL" status --json
run_bench "status --json --brief" "$AGHCTL" status --json --brief
run_bench "history --json --limit 50" "$AGHCTL" history --json --limit 50 --offset 0
run_bench "logs core 100" "$AGHCTL" logs core 100

pid=$("$AGHCTL" status --json --brief 2>/dev/null | sed -n 's/.*"pid":\([0-9][0-9]*\).*/\1/p')
if [ -n "$pid" ] && [ -r "/proc/$pid/io" ]; then
  echo "== core /proc/$pid/io =="
  cat "/proc/$pid/io"
fi
