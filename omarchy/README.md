# Omarchy Linux + Chrome Integration

First-class desktop integration for [Omarchy Linux](https://omarchy.org/) (Arch + Hyprland + Quickshell + Google Chrome).

## What This Adds

- **Isolated `icp` launcher (`~/.local/bin/icp`):** Runs Python in `-I` isolated mode with inherited `PYTHON*` variables scrubbed.
- **Persistent desktop config (`~/.config/icp/config.json`):** Stores your loopback `anisette_url` (`http://127.0.0.1:6969`) and enables `require_keyring: true` so Chrome's native host and systemd background sync work seamlessly without shell-profile env hacks, while refusing plaintext `master.key` fallback if GNOME Keyring is locked.
- **Hardened Chrome Extension (`extension/`):**
  - HTTPS-only, top-frame-only (`all_frames: false`)
  - Closed Shadow DOM dropdown with clickjacking tamper detection
  - `e.isTrusted` + user-activation / keyboard-navigation gating
  - Two-step least-privilege native protocol (`match` returns metadata only; `get_credential` / `totp` fetch secrets on demand after a trusted user click; `notes` never leave the host)
  - Authoritative origin derivation from Chrome `sender.url` / pinned tab origin
- **Floating Omarchy TUI Launcher:** Installs `iCloud Passwords` into your app launcher (`Super+Space`), opening `icp show` in a floating terminal (`TUI.float`) with `wl-copy --sensitive --paste-once` and 30-second clipboard auto-clear.
- **Systemd User Units:**
  - `icp-anisette.service`: runs local `anisette-rs` strictly on `127.0.0.1:6969`
  - `icp-sync.timer` / `icp-sync.service`: runs `icp sync --background` every 6 hours
- **Omarchy Quickshell Bar Widget:** Optional status icon showing vault sync state (highlights if sign-in is needed or sync fails) with a theme-following `PopupCard` for opening the passwords TUI, syncing, or signing in.

## Quickstart on Omarchy

### 1. Load the Chrome Extension
1. Open Google Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select this repository's `extension/` directory.
4. Copy the 32-character **Extension ID** shown on the card.

### 2. Run the Omarchy Installer
```bash
chmod +x omarchy/install-omarchy.sh
omarchy/install-omarchy.sh --chrome-ext-id <YOUR_32_CHAR_EXTENSION_ID>
```
Pass `--enable-bar-widget` if you want the installer to place the status icon directly on the right side of your Omarchy bar, or `--no-bar-widget` to skip installing the shell plugin.

### 3. Start a Local Anisette Server (Loopback Only)
Build/install [`Sank6/anisette-rs`](https://github.com/Sank6/anisette-rs) so the binary lives at `~/.local/bin/anisette-server`, then start the user service:
```bash
systemctl --user enable --now icp-anisette.service
```
Using a local loopback server avoids sharing Apple machine-identity metadata with third-party servers.

### 4. Sign In Once
```bash
icp login
```
- Enter your Apple ID, password, and 2FA code (entered hidden via `getpass`).
- Pick your device's escrow bottle and enter its passcode once to join your Octagon trust circle.
- Reload the Chrome extension in `chrome://extensions`.

### Optional: Hyprland Keybinding
To open the floating `iCloud Passwords` TUI on a hotkey (e.g., `Super+Shift+P`), add a binding to `~/.config/hypr/bindings.lua` following Omarchy's Hyprland guide, launching `xdg-terminal-exec --app-id=TUI.float -e icp show`.
