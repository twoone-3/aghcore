SKIPUNZIP=1

language="zh"
locale=$(getprop persist.sys.locale || getprop ro.product.locale || getprop persist.sys.language)
if echo "$locale" | grep -qi "en"; then
  language="en"
fi

function info() {
  [ "$language" = "en" ] && ui_print "$1" || ui_print "$2"
}

function error() {
  [ "$language" = "en" ] && abort "$1" || abort "$2"
}

info "- 🚀 Installing AGH Core for $ARCH" "- 🚀 开始安装 AGH Core for $ARCH"

AGH_DIR="/data/adb/aghcore"
BIN_DIR="$AGH_DIR/bin"
TESTS_DIR="$AGH_DIR/tests"
CONFIG_FILE="$AGH_DIR/agh.json"
DATA_DIR="$AGH_DIR/data"
FILTER_DIR="$DATA_DIR/filters"
LOG_DIR="$AGH_DIR/logs"
RUN_DIR="$AGH_DIR/run"
BACKUP_DIR="$AGH_DIR/backups"

prepare_dirs() {
  mkdir -p "$BIN_DIR" "$TESTS_DIR" "$FILTER_DIR" "$LOG_DIR" "$RUN_DIR" "$BACKUP_DIR"
}

check_arch() {
  if [ "$ARCH" != "arm64" ]; then
    error "- ❌ Unsupported architecture: $ARCH (requires arm64/ARMv8)." \
          "- ❌ 不支持的架构：$ARCH（需要 arm64/ARMv8）。"
  fi
}

check_arch

info "- 📦 Extracting module files..." "- 📦 解压模块文件..."
unzip -o "$ZIPFILE" "action.sh" -d "$MODPATH" >/dev/null 2>&1
unzip -o "$ZIPFILE" "module.prop" -d "$MODPATH" >/dev/null 2>&1
unzip -o "$ZIPFILE" "service.sh" -d "$MODPATH" >/dev/null 2>&1
unzip -o "$ZIPFILE" "uninstall.sh" -d "$MODPATH" >/dev/null 2>&1
unzip -o "$ZIPFILE" "webroot/*" -d "$MODPATH" >/dev/null 2>&1

extract_binaries() {
  prepare_dirs
  unzip -o "$ZIPFILE" "bin/*" -d "$AGH_DIR" >/dev/null 2>&1 || {
    error "- ❌ Failed to extract binary files" "- ❌ 解压二进制文件失败"
  }
  unzip -o "$ZIPFILE" "tests/*" -d "$AGH_DIR" >/dev/null 2>&1 || true
}

extract_payload() {
  prepare_dirs
  # Bundled rule files are only initial seeds. Never overwrite downloaded
  # filter files (data/filters/<name>.txt) when upgrading the module.
  seed_dir="$TMPDIR/aghcore-data"
  rm -rf "$seed_dir"
  mkdir -p "$seed_dir"
  unzip -o "$ZIPFILE" "data/*" -d "$seed_dir" >/dev/null 2>&1 || {
    rm -rf "$seed_dir"
    error "- ❌ Failed to extract data files" "- ❌ 解压数据文件失败"
  }
  if [ -d "$seed_dir/data/filters" ]; then
    for seed in "$seed_dir"/data/filters/*; do
      [ -f "$seed" ] || continue
      name="${seed##*/}"
      if [ ! -f "$FILTER_DIR/$name" ]; then
        cp -f "$seed" "$FILTER_DIR/$name"
        touch -t 197001010000 "$FILTER_DIR/$name" 2>/dev/null || true
      fi
    done
  fi
  if [ -f "$seed_dir/data/user-rules.txt" ] && [ ! -f "$DATA_DIR/user-rules.txt" ]; then
    cp -f "$seed_dir/data/user-rules.txt" "$DATA_DIR/user-rules.txt"
    chmod 0644 "$DATA_DIR/user-rules.txt" 2>/dev/null || true
  fi
  rm -rf "$seed_dir"
  # Remove the legacy always-loaded list; default rules now come from the
  # configured awavenue filter source.
  rm -f "$FILTER_DIR/builtin.txt"
  if [ "$1" = "1" ] && [ -f "$CONFIG_FILE" ]; then
    # Migrate the old default run_group=net_raw to the dedicated GID.
    if grep -q '"run_group"[[:space:]]*:[[:space:]]*"net_raw"' "$CONFIG_FILE"; then
      cfg_tmp="$CONFIG_FILE.tmp"
      if sed 's/"run_group"[[:space:]]*:[[:space:]]*"net_raw"/"run_group": "65000"/' \
          "$CONFIG_FILE" >"$cfg_tmp" && [ -s "$cfg_tmp" ]; then
        mv -f "$cfg_tmp" "$CONFIG_FILE"
        chmod 0644 "$CONFIG_FILE" 2>/dev/null || true
        info "- 🔄 Migrated run_group from net_raw to dedicated GID 65000" \
             "- 🔄 已将 run_group 从 net_raw 迁移为专用 GID 65000"
      else
        rm -f "$cfg_tmp"
      fi
    fi
    return 0
  fi
  unzip -p "$ZIPFILE" "agh.json" >"$CONFIG_FILE" 2>/dev/null || {
    rm -f "$CONFIG_FILE"
    error "- ❌ Failed to install agh.json" "- ❌ 安装 agh.json 失败"
  }
}

extract_keep_config() {
  info "- 🌈 Keeping old configuration..." "- 🌈 保留原配置..."
  extract_binaries
  extract_payload 1
}

extract_no_config() {
  info "- 💾 Backing up old configuration into backups/..." "- 💾 正在将旧配置备份到 backups/..."
  prepare_dirs
  [ -f "$CONFIG_FILE" ] && mv -f "$CONFIG_FILE" "$BACKUP_DIR/agh.json.bak"
  extract_binaries
  extract_payload 0
}

agh_pids() {
  local p comm
  for p in /proc/[0-9]*; do
    comm=""
    read -r comm <"$p/comm" 2>/dev/null
    case "$comm" in
      aghcore|aghctl) ;;
      *) continue ;;
    esac
    echo "${p#/proc/}"
  done
}

stop_processes() {
  for p in $(agh_pids); do
    kill "$p" 2>/dev/null
  done
  waited=0
  while [ -n "$(agh_pids)" ] && [ "$waited" -lt 5 ]; do
    sleep 1
    waited=$((waited + 1))
  done
  for p in $(agh_pids); do
    kill -9 "$p" 2>/dev/null
  done
}

if [ -x "$BIN_DIR/aghctl" ]; then
  info "- ⏹️ Found old version, stopping DNS core and clearing iptables..." "- ⏹️ 发现旧版本，正在停止 DNS 核心并清理 iptables..."
  "$BIN_DIR/aghctl" stop >/dev/null 2>&1
fi
if [ -n "$(agh_pids)" ]; then
  stop_processes
fi

if [ -f "$CONFIG_FILE" ]; then
  info "- 🔄 Do you want to keep the old configuration? (If not, it will be backed up)" "- 🔄 是否保留原来的配置文件？（若不保留则自动备份）"
  info "- 🔊 (Volume Up = Yes, Volume Down = No, 30s no input = Yes)" "- 🔊 （音量上键 = 是, 音量下键 = 否，30秒无操作 = 是）"
  START_TIME=$(date +%s)
  while true; do
    NOW_TIME=$(date +%s)
    if [ $((NOW_TIME - START_TIME)) -gt 29 ]; then
      info "- ⏰ No input detected after 30 seconds, defaulting to keep old configuration." "- ⏰ 30秒无输入，默认保留原配置。"
      extract_keep_config
      break
    fi
    REMAIN=$((30 - (NOW_TIME - START_TIME)))
    timeout "$REMAIN" getevent -lc 1 2>&1 | grep KEY_VOLUME >"$TMPDIR/events"
    NOW_TIME=$(date +%s)
    if [ $((NOW_TIME - START_TIME)) -gt 29 ]; then
      info "- ⏰ No input detected after 30 seconds, defaulting to keep old configuration." "- ⏰ 30秒无输入，默认保留原配置。"
      extract_keep_config
      break
    fi
    if grep -q KEY_VOLUMEUP "$TMPDIR/events"; then
      extract_keep_config
      break
    elif grep -q KEY_VOLUMEDOWN "$TMPDIR/events"; then
      extract_no_config
      break
    fi
  done
else
  info "- 📦 First time installation, extracting files..." "- 📦 第一次安装，正在解压文件..."
  extract_binaries
  extract_payload 0
fi

info "- 🔐 Setting permissions..." "- 🔐 设置权限..."
chmod +x "$BIN_DIR/aghctl" "$BIN_DIR/aghcore"
[ -d "$TESTS_DIR" ] && chmod +x "$TESTS_DIR"/*.sh 2>/dev/null || true
[ -f "$CONFIG_FILE" ] && chmod 0644 "$CONFIG_FILE"
chmod +x "$MODPATH"/*.sh

info "- 🎉 Installation completed, please reboot." "- 🎉 安装完成，请重启设备。"
