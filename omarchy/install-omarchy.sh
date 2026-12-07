#!/usr/bin/env bash
# First-class Omarchy Linux + Chrome installer for iCloud Keychain for Linux.
#
# Sets up:
#   1. Isolated Python venv + ~/.local/bin/icp launcher (scrubs inherited Python env vars)
#   2. Persistent ~/.config/icp/config.json (loopback anisette URL + require_keyring=true)
#   3. Chrome NativeMessagingHost registration (when --chrome-ext-id <id> is supplied)
#   4. Floating Omarchy TUI desktop launcher (~/.local/share/applications/iCloud Passwords.desktop)
#   5. Systemd user units for background sync (icp-sync.timer) and loopback anisette-rs
#   6. Native Omarchy Quickshell bar widget (~/.config/omarchy/plugins/<user>.icloud-passwords/)
#
# Usage:
#   omarchy/install-omarchy.sh [--chrome-ext-id EXT_ID] [--anisette-url URL]
#                              [--allow-remote-anisette] [--no-bar-widget] [--enable-bar-widget]
set -euo pipefail

CHROME_EXT_ID=""
ANISETTE_URL="http://127.0.0.1:6969"
ANISETTE_EXPLICIT=0
ALLOW_REMOTE_ANISETTE=0
INSTALL_BAR_WIDGET=1
ENABLE_BAR_WIDGET=0

while [ $# -gt 0 ]; do
  case "$1" in
    --chrome-ext-id)
      [ $# -ge 2 ] || { echo "error: --chrome-ext-id requires a value" >&2; exit 2; }
      CHROME_EXT_ID="$2"
      shift 2
      ;;
    --anisette-url)
      [ $# -ge 2 ] || { echo "error: --anisette-url requires a value" >&2; exit 2; }
      ANISETTE_URL="$2"
      ANISETTE_EXPLICIT=1
      shift 2
      ;;
    --allow-remote-anisette)
      ALLOW_REMOTE_ANISETTE=1
      shift
      ;;
    --no-bar-widget)
      INSTALL_BAR_WIDGET=0
      shift
      ;;
    --enable-bar-widget)
      INSTALL_BAR_WIDGET=1
      ENABLE_BAR_WIDGET=1
      shift
      ;;
    -h|--help)
      sed -n '2,16p' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -n "$CHROME_EXT_ID" ] && [[ ! "$CHROME_EXT_ID" =~ ^[a-p]{32}$ ]]; then
  echo "error: invalid Chrome extension ID (expected 32 lowercase letters a-p)" >&2
  exit 2
fi

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="$HOME/.local/bin"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
APPS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

# Enforce loopback-only Anisette URL unless the user explicitly opts in to a remote HTTPS server.
python3 -I -c '
import ipaddress, sys
from urllib.parse import urlsplit
url, allow_remote = sys.argv[1], sys.argv[2] == "1"
parts = urlsplit(url.strip())
host = (parts.hostname or "").strip("[]").lower()
if parts.scheme not in ("http", "https") or not host:
    raise SystemExit("error: invalid --anisette-url")
is_loopback = host == "localhost"
if not is_loopback:
    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = False
if not is_loopback:
    if not allow_remote:
        raise SystemExit("error: refusing non-loopback --anisette-url without --allow-remote-anisette")
    if parts.scheme != "https":
        raise SystemExit("error: remote --anisette-url must use https://")
' "$ANISETTE_URL" "$ALLOW_REMOTE_ANISETTE"

# 1. Ensure Python venv is present and icp is installed.
if [ ! -x "$REPO/.venv/bin/python" ]; then
  echo "Creating Python virtual environment in $REPO/.venv..."
  python3 -m venv "$REPO/.venv"
fi
if ! "$REPO/.venv/bin/python" -I -c "import icp" >/dev/null 2>&1; then
  echo "Installing icp into $REPO/.venv..."
  "$REPO/.venv/bin/pip" install -e "$REPO"
fi

# 2. Install isolated ~/.local/bin/icp wrapper using safe shell quoting (no unquoted heredoc).
mkdir -p "$LOCAL_BIN"
WRAPPER_TMP="$(mktemp "$LOCAL_BIN/.icp.XXXXXX")"
chmod 0755 "$WRAPPER_TMP"
"$REPO/.venv/bin/python" -I -c '
import pathlib, shlex, sys
out, py = sys.argv[1], sys.argv[2]
script = (
    "#!/usr/bin/env bash\n"
    "set -euo pipefail\n"
    "unset PYTHONPATH PYTHONSTARTUP PYTHONHOME PYTHONINSPECT PYTHONUSERBASE PYTHONOPTIMIZE\n"
    f"exec {shlex.quote(py)} -I -m icp.cli.app \"$@\"\n"
)
pathlib.Path(out).write_text(script, encoding="utf-8")
' "$WRAPPER_TMP" "$REPO/.venv/bin/python"
mv -f "$WRAPPER_TMP" "$LOCAL_BIN/icp"
echo "installed: $LOCAL_BIN/icp"

# 3. Persist secure Omarchy defaults in ~/.config/icp/config.json.
if [ "$ANISETTE_EXPLICIT" -eq 1 ] || [ ! -f "${XDG_CONFIG_HOME:-$HOME/.config}/icp/config.json" ]; then
  "$LOCAL_BIN/icp" config --anisette-url "$ANISETTE_URL" --require-keyring on >/dev/null
else
  "$LOCAL_BIN/icp" config --require-keyring on >/dev/null
fi
echo "configured: ${XDG_CONFIG_HOME:-$HOME/.config}/icp/config.json (require_keyring=on)"

# 4. Register Chrome NativeMessagingHost if extension ID was provided.
if [ -n "$CHROME_EXT_ID" ]; then
  "$REPO/host/install.sh" "$CHROME_EXT_ID" --no-firefox
else
  echo "note: pass --chrome-ext-id <32-char-id> after loading $REPO/extension in chrome://extensions"
fi

# 5. Install floating Omarchy TUI desktop launcher with freedesktop-safe escaping.
mkdir -p "$APPS_DIR"
DESKTOP_TMP="$(mktemp "$APPS_DIR/.icp-desktop.XXXXXX")"
chmod 0755 "$DESKTOP_TMP"
"$REPO/.venv/bin/python" -I -c '
import pathlib, sys
out, icp_bin = sys.argv[1], sys.argv[2]
if any(ord(c) < 0x20 or c in "\n\r" for c in icp_bin):
    raise SystemExit("error: control character in icp launcher path")
# Freedesktop Desktop Entry Exec quoting: escape \, ", `, $, and %
escaped = (icp_bin.replace("\\", "\\\\")
                  .replace("\"", "\\\"")
                  .replace("`", "\\`")
                  .replace("$", "\\$")
                  .replace("%", "%%"))
content = (
    "[Desktop Entry]\n"
    "Version=1.0\n"
    "Name=iCloud Passwords\n"
    "Comment=Browse iCloud Keychain passwords and 2FA codes\n"
    f"Exec=xdg-terminal-exec --app-id=TUI.float -e \"{escaped}\" show\n"
    "Terminal=false\n"
    "Type=Application\n"
    "Icon=dialog-password\n"
    "Categories=Utility;Security;\n"
    "StartupNotify=true\n"
)
pathlib.Path(out).write_text(content, encoding="utf-8")
' "$DESKTOP_TMP" "$LOCAL_BIN/icp"
mv -f "$DESKTOP_TMP" "$APPS_DIR/iCloud Passwords.desktop"
echo "installed: $APPS_DIR/iCloud Passwords.desktop"

# 6. Install systemd user units for background sync and loopback anisette-rs.
mkdir -p "$SYSTEMD_USER_DIR"
install -m 0644 "$REPO/omarchy/systemd/icp-sync.service" "$SYSTEMD_USER_DIR/icp-sync.service"
install -m 0644 "$REPO/omarchy/systemd/icp-sync.timer" "$SYSTEMD_USER_DIR/icp-sync.timer"
install -m 0644 "$REPO/omarchy/systemd/icp-anisette.service" "$SYSTEMD_USER_DIR/icp-anisette.service"
echo "installed: systemd user units in $SYSTEMD_USER_DIR"

if command -v systemctl >/dev/null 2>&1 && [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -S "${XDG_RUNTIME_DIR}/bus" ]; then
  systemctl --user daemon-reload
  if [ -x "$LOCAL_BIN/anisette-server" ]; then
    systemctl --user enable --now icp-anisette.service
    systemctl --user enable --now icp-sync.timer
    echo "enabled: icp-anisette.service (127.0.0.1:6969) and icp-sync.timer"
  elif [ "$ANISETTE_EXPLICIT" -eq 1 ]; then
    systemctl --user enable --now icp-sync.timer
    echo "enabled: icp-sync.timer (using configured anisette URL)"
  else
    echo "note: install anisette-rs to $LOCAL_BIN/anisette-server, then run:"
    echo "  systemctl --user enable --now icp-anisette.service icp-sync.timer"
  fi
fi

# 7. Install Omarchy Quickshell bar widget plugin.
if [ "$INSTALL_BAR_WIDGET" -eq 1 ]; then
  PLUGIN_AUTHOR="$(id -un | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]//g')"
  [ -n "$PLUGIN_AUTHOR" ] || PLUGIN_AUTHOR="user"
  PLUGIN_ID="${PLUGIN_AUTHOR}.icloud-passwords"
  PLUGIN_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/omarchy/plugins/${PLUGIN_ID}"
  mkdir -p "$PLUGIN_DIR/i18n"

  "$REPO/.venv/bin/python" -I -c '
import json, pathlib, sys
tpl_path, out_path, pid, author = sys.argv[1:]
data = json.loads(pathlib.Path(tpl_path).read_text(encoding="utf-8"))
data["id"] = pid
data["author"] = author
pathlib.Path(out_path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
' "$REPO/omarchy/plugin/manifest.json.template" "$PLUGIN_DIR/manifest.json" "$PLUGIN_ID" "$PLUGIN_AUTHOR"

  "$REPO/.venv/bin/python" -I -c '
import json, pathlib, sys
src, dst, pid, icp_bin = sys.argv[1:]
# JSON-encode string contents safely for QML string literal substitution.
safe_pid = json.dumps(pid)[1:-1]
safe_bin = json.dumps(icp_bin)[1:-1]
text = (pathlib.Path(src).read_text(encoding="utf-8")
        .replace("__PLUGIN_ID__", safe_pid)
        .replace("__ICP_BIN__", safe_bin))
pathlib.Path(dst).write_text(text, encoding="utf-8")
' "$REPO/omarchy/plugin/BarWidget.qml" "$PLUGIN_DIR/BarWidget.qml" "$PLUGIN_ID" "$LOCAL_BIN/icp"

  install -m 0644 "$REPO/omarchy/plugin/KeychainIcon.qml" "$PLUGIN_DIR/KeychainIcon.qml"
  install -m 0644 "$REPO/omarchy/plugin/i18n/en.json" "$PLUGIN_DIR/i18n/en.json"
  echo "installed: Omarchy bar plugin $PLUGIN_DIR"

  if command -v omarchy >/dev/null 2>&1; then
    if omarchy plugin validate "$PLUGIN_DIR"; then
      if [ "$ENABLE_BAR_WIDGET" -eq 1 ]; then
        omarchy plugin enable "$PLUGIN_ID" --section right
      else
        echo "To enable and place the widget on your Omarchy bar, run:"
        echo "  omarchy plugin enable $PLUGIN_ID --section right"
      fi
    fi
  fi
fi

echo ""
echo "Omarchy setup complete!"
echo "Next steps:"
echo "  1. Ensure your local anisette-rs server is running on $ANISETTE_URL"
echo "  2. Run: icp login"
echo "  3. Launch anytime via Super+Space -> 'iCloud Passwords' or in Chrome via the extension"
