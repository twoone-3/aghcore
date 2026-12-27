#!/system/bin/sh
# Run on a rooted Android device: sh tests/device-smoke.sh
set -u

AGHCTL="${AGHCTL:-/data/adb/aghcore/bin/aghctl}"
failures=0

pass() {
  echo "[PASS] $1"
}

fail() {
  echo "[FAIL] $1"
  failures=$((failures + 1))
}

if [ ! -x "$AGHCTL" ]; then
  fail "aghctl binary is executable: $AGHCTL"
  exit 1
fi
pass "aghctl executable"

if "$AGHCTL" version 2>/dev/null | grep -q '^aghctl '; then
  pass "aghctl version"
else
  fail "aghctl version"
fi

if "$AGHCTL" config get --json >/dev/null 2>&1; then
  pass "config get --json"
else
  fail "config get --json"
fi

status_json=$("$AGHCTL" status --json --brief 2>/dev/null || true)
if echo "$status_json" | grep -q '"running":'; then
  pass "status --json --brief"
else
  fail "status --json --brief"
fi

history_json=$("$AGHCTL" history --json --limit 1 --offset 0 2>/dev/null || true)
if echo "$history_json" | grep -q '"items":'; then
  pass "history --json"
else
  fail "history --json"
fi

if [ "$failures" -ne 0 ]; then
  echo "device smoke: $failures failure(s)"
  exit 1
fi
echo "device smoke: ALL PASS"
