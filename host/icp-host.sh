#!/usr/bin/env bash
# Launcher for the native-messaging host. The browser execs this with the extension's stdio.
# Clears inherited Python environment variables and invokes Python in isolated mode (-I) so an
# inherited browser environment cannot inject code into the process that decrypts the vault.
set -euo pipefail

unset PYTHONPATH PYTHONSTARTUP PYTHONHOME PYTHONINSPECT PYTHONUSERBASE PYTHONOPTIMIZE

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

resolve_shebang_python() {
  local entry="$1" line tok1 tok2
  line="$(sed -n '1s/^#!//p' "$entry")"
  tok1="$(printf '%s\n' "$line" | awk '{print $1}')"
  tok2="$(printf '%s\n' "$line" | awk '{print $2}')"
  if [ -z "$tok1" ]; then
    return 1
  fi
  if [ "$(basename "$tok1")" = "env" ]; then
    # Only accept an explicit absolute path after env (or standard system python3).
    case "$tok2" in
      /*) [ -f "$tok2" ] && [ -x "$tok2" ] && { printf '%s\n' "$tok2"; return 0; } ;;
      python3|python) [ -x "/usr/bin/$tok2" ] && { printf '/usr/bin/%s\n' "$tok2"; return 0; } ;;
    esac
    return 1
  fi
  [ -f "$tok1" ] && [ -x "$tok1" ] && { printf '%s\n' "$tok1"; return 0; }
  return 1
}

PY="$REPO/.venv/bin/python"
if [ ! -f "$PY" ] || [ ! -x "$PY" ]; then
  PY=""
  for entry in "$HOME/.local/bin/icp" /usr/local/bin/icp /usr/bin/icp; do
    [ -f "$entry" ] && [ -x "$entry" ] || continue
    if resolved="$(resolve_shebang_python "$entry")"; then
      PY="$resolved"
      break
    fi
  done
fi
if [ -z "$PY" ]; then
  PY="/usr/bin/python3"
fi
[ -x "$PY" ] || { echo "error: no usable Python interpreter found" >&2; exit 1; }

# SecretStorage needs the session bus address even if the browser omits it.
if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
  bus="${XDG_RUNTIME_DIR:-/run/user/$UID}/bus"
  if [ -S "$bus" ]; then
    export DBUS_SESSION_BUS_ADDRESS="unix:path=$bus"
  fi
fi

# Run isolated (-I) and explicitly import from the venv or fixed REPO path (never inherited PYTHONPATH).
if [ "$PY" = "$REPO/.venv/bin/python" ]; then
  exec "$PY" -I -m icp.vault.host
fi
exec "$PY" -I -c "import sys; sys.path.insert(0, sys.argv.pop(1)); from icp.vault.host import main; raise SystemExit(main())" "$REPO"
