#!/system/bin/sh
[ -x "/data/adb/aghcore/bin/aghctl" ] && /data/adb/aghcore/bin/aghctl stop >/dev/null 2>&1
rm -rf "/data/adb/aghcore"
