#!/bin/bash
# Install soyal-logger as a launchd service without Homebrew.
# (With Homebrew use: brew install eoleedi/tap/soyal-logger && brew services start soyal-logger)
#
#   ./install.sh [--output DIR] [--port N]                  per-user LaunchAgent (runs while you are logged in)
#   sudo ./install.sh --system [--output DIR] [--port N]    LaunchDaemon (runs at boot, no login needed)
#   ./install.sh --uninstall   (or: sudo ./install.sh --system --uninstall)
set -euo pipefail

LABEL="local.soyal-logger"
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="/usr/bin/python3"
MODE="user"; OUTPUT=""; PORT=""; UNINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --system) MODE="system" ;;
    --output) OUTPUT="$2"; shift ;;
    --port) PORT="$2"; shift ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

if [ "$MODE" = "system" ]; then
  [ "$(id -u)" = 0 ] || { echo "--system needs sudo" >&2; exit 1; }
  RUN_USER="${SUDO_USER:-root}"
  APP_DIR="/usr/local/lib/soyal-logger"
  CONF="/usr/local/etc/soyal-logger/config.json"
  PLIST="/Library/LaunchDaemons/$LABEL.plist"
  LOG="/usr/local/var/log/soyal-logger.log"
  DOMAIN="system"
else
  RUN_USER="$(id -un)"
  APP_DIR="$HOME/Library/Application Support/soyal-logger"
  CONF="$HOME/.config/soyal-logger/config.json"
  PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
  LOG="$HOME/Library/Logs/soyal-logger.log"
  DOMAIN="gui/$(id -u)"
fi

launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true

if [ "$UNINSTALL" = 1 ]; then
  rm -f "$PLIST"; rm -rf "$APP_DIR"
  echo "Uninstalled. Config ($CONF), log ($LOG) and your data folder were left in place."
  exit 0
fi

[ -x "$PY" ] || { echo "$PY not found. Install Command Line Tools: xcode-select --install" >&2; exit 1; }

mkdir -p "$APP_DIR" "$(dirname "$LOG")" "$(dirname "$PLIST")"
cp "$HERE/soyal_logger.py" "$APP_DIR/soyal_logger.py"

INIT_ARGS=()
[ -n "$OUTPUT" ] && INIT_ARGS+=(--output-dir "$OUTPUT")
[ -n "$PORT" ] && INIT_ARGS+=(--port "$PORT")
if [ ! -f "$CONF" ] || [ ${#INIT_ARGS[@]} -gt 0 ]; then
  if [ "$MODE" = "system" ] && [ -z "$OUTPUT" ] && [ ! -f "$CONF" ]; then
    INIT_ARGS+=(--output-dir "/Users/Shared/SoyalData")
  fi
  "$PY" -I "$APP_DIR/soyal_logger.py" --config "$CONF" --init ${INIT_ARGS[@]+"${INIT_ARGS[@]}"}
fi
OUT_DIR="$("$PY" -c 'import json,os,sys;print(os.path.expanduser(json.load(open(sys.argv[1]))["output_dir"]))' "$CONF")"
mkdir -p "$OUT_DIR"

USER_KEY=""
if [ "$MODE" = "system" ]; then
  chown -R "$RUN_USER" "$OUT_DIR" "$(dirname "$CONF")"
  touch "$LOG"; chown "$RUN_USER" "$LOG"
  USER_KEY="<key>UserName</key><string>$RUN_USER</string>"
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PY</string>
    <string>-I</string>
    <string>$APP_DIR/soyal_logger.py</string>
    <string>--config</string>
    <string>$CONF</string>
  </array>
  $USER_KEY
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
EOF
plutil -lint "$PLIST" >/dev/null

launchctl bootstrap "$DOMAIN" "$PLIST"
launchctl enable "$DOMAIN/$LABEL"
sleep 2
if launchctl print "$DOMAIN/$LABEL" | grep -q "state = running"; then
  echo "soyal-logger is running ($DOMAIN/$LABEL), writing to $OUT_DIR. Log: $LOG"
else
  echo "Service loaded but not running yet; check $LOG" >&2
fi
