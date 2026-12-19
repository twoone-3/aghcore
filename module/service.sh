#!/system/bin/sh
BIN="/data/adb/aghcore/bin/aghctl"

[ -x "$BIN" ] || exit 1

# The daemon waits for bootanim, starts AGH Core, and watches the disable flag.
# A lock file prevents duplicates; an old daemon on soft reboot simply keeps running.
"$BIN" daemon >/dev/null 2>&1 &
