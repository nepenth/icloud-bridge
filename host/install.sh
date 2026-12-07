#!/usr/bin/env bash
# Register the native-messaging host with Chromium-family browsers (incl. Chrome/Helium) and Firefox.
#
# Usage: host/install.sh [CHROME_EXTENSION_ID] [--firefox-id GECKO_ID]
# For Chrome/Chromium/Helium, get CHROME_EXTENSION_ID from the browser's Extensions page after
# loading ./extension unpacked, and pass it here.
#
# Builds JSON manifests safely via Python's json serializer (no sed interpolation) and writes them
# atomically with mode 0600. Re-run after moving the repo.
set -euo pipefail

EXT_ID=""
GECKO_ID="icp-linux@local"
INSTALL_FIREFOX=1

while [ $# -gt 0 ]; do
  case "$1" in
    --firefox-id)
      [ $# -ge 2 ] || { echo "error: --firefox-id requires a value" >&2; exit 2; }
      GECKO_ID="$2"
      shift 2
      ;;
    --no-firefox)
      INSTALL_FIREFOX=0
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [CHROME_EXTENSION_ID] [--firefox-id GECKO_ID] [--no-firefox]"
      exit 0
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
    *)
      if [ -n "$EXT_ID" ]; then
        echo "error: unexpected extra argument: $1" >&2
        exit 2
      fi
      EXT_ID="$1"
      shift
      ;;
  esac
done

if [ -n "$EXT_ID" ]; then
  if [[ ! "$EXT_ID" =~ ^[a-p]{32}$ ]]; then
    echo "error: invalid Chromium extension ID (expected 32 lowercase letters a-p)" >&2
    exit 2
  fi
fi

if [[ ! "$GECKO_ID" =~ ^[A-Za-z0-9._@-]+$ ]]; then
  echo "error: invalid Firefox gecko extension ID" >&2
  exit 2
fi

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAUNCHER="$REPO/host/icp-host.sh"

if [ ! -f "$LAUNCHER" ] || [ -L "$LAUNCHER" ]; then
  echo "error: launcher is missing or is a symlink: $LAUNCHER" >&2
  exit 1
fi
chmod 0755 "$LAUNCHER"

PY="$REPO/.venv/bin/python"
[ -x "$PY" ] || PY="/usr/bin/python3"

HOST_NAME="org.icp.native"
installed=0

write_manifest() {  # $1 = manifest JSON, $2 = target dir (created if absent)
  local manifest="$1" dir="$2" tmp
  mkdir -p "$dir"
  tmp="$(mktemp "$dir/.${HOST_NAME}.XXXXXX")"
  chmod 0600 "$tmp"
  printf '%s\n' "$manifest" > "$tmp"
  mv -f "$tmp" "$dir/$HOST_NAME.json"
  echo "installed: $dir/$HOST_NAME.json"
  installed=$((installed + 1))
}

install_if_present() {  # $1 = manifest JSON, $2 = target NativeMessagingHosts dir
  local dir="$2"
  [ -d "$(dirname "$dir")" ] || return 0
  write_manifest "$1" "$dir"
}

# --- Chromium-family (Chrome, Chromium, Helium, Brave, Edge) ---
if [ -n "$EXT_ID" ]; then
  CHROME_MANIFEST="$("$PY" -I -c '
import json, sys
launcher, ext_id = sys.argv[1], sys.argv[2]
print(json.dumps({
    "name": "org.icp.native",
    "description": "Apple Passwords native messaging host",
    "path": launcher,
    "type": "stdio",
    "allowed_origins": [f"chrome-extension://{ext_id}/"],
}, indent=2))
' "$LAUNCHER" "$EXT_ID")"
  for d in \
    "$HOME/.config/google-chrome/NativeMessagingHosts" \
    "$HOME/.config/chromium/NativeMessagingHosts" \
    "$HOME/.config/helium/NativeMessagingHosts" \
    "$HOME/.config/net.imput.helium/NativeMessagingHosts" \
    "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts" \
    "$HOME/.config/microsoft-edge/NativeMessagingHosts"; do
    install_if_present "$CHROME_MANIFEST" "$d"
  done
else
  echo "No Chromium extension id given; skipping Chromium-family (pass it as arg 1 to enable)." >&2
fi

# --- Firefox ---
if [ "$INSTALL_FIREFOX" -eq 1 ]; then
  FIREFOX_MANIFEST="$("$PY" -I -c '
import json, sys
launcher, gecko_id = sys.argv[1], sys.argv[2]
print(json.dumps({
    "name": "org.icp.native",
    "description": "Apple Passwords native messaging host",
    "path": launcher,
    "type": "stdio",
    "allowed_extensions": [gecko_id],
}, indent=2))
' "$LAUNCHER" "$GECKO_ID")"
  if command -v firefox >/dev/null 2>&1 || [ -d "$HOME/.mozilla" ]; then
    write_manifest "$FIREFOX_MANIFEST" "$HOME/.mozilla/native-messaging-hosts"
  fi
  if command -v librewolf >/dev/null 2>&1 || [ -d "$HOME/.librewolf" ]; then
    write_manifest "$FIREFOX_MANIFEST" "$HOME/.librewolf/native-messaging-hosts"
  fi
fi

if [ "$installed" -eq 0 ]; then
  echo "No supported browser config dir found; nothing installed." >&2
  exit 1
fi
echo "Done. Reload the extension; the popup should connect to the host."
