# Arch / Omarchy Linux + Chrome Integration (`icloud-bridge`)

Distro-neutral Arch Linux packaging with first-class [Omarchy Linux](https://omarchy.org/) desktop integration (Arch + Hyprland + Quickshell + Google Chrome + GNOME Keyring).

## What the Arch Package Installs

The `arch=('any')` package `icloud-bridge` uses Arch's native system Python libraries (`python-cryptography`, `python-pynacl`, `python-requests`, `python-secretstorage`) plus a vendored pure-Python `icp.auth._pysrp` module so Arch minor Python upgrades never break a bundled virtualenv.

| Path | Purpose |
|---|---|
| `/usr/bin/icloud-bridge` (symlink `/usr/bin/icp`) | Isolated Python (`-I`) CLI launcher with `PYTHON*` env vars scrubbed |
| `/usr/bin/icloud-bridge-omarchy-setup` (symlink `/usr/bin/icp-omarchy-setup`) | Idempotent per-user setup & upgrade helper (config, bar widget, user timer, extra browsers) |
| `/usr/bin/icloud-bridge-anisette-setup` (symlink `/usr/bin/icp-anisette-setup`) | Rootless Podman Windows-ADI Anisette builder & loopback-only Quadlet installer |
| `/usr/lib/icloud-bridge/` | Hardened `icp` package + isolated `icp-host` NativeMessagingHost launcher |
| `/etc/opt/chrome/native-messaging-hosts/org.icp.native.json` | Root-owned Chrome host manifest wired to the path-derived Extension ID (`bjdjhhckiephagmdhknfppialmgeeefg`) |
| `/etc/chromium/native-messaging-hosts/org.icp.native.json` | Root-owned Chromium host manifest wired to the same path-derived Extension ID |
| `/usr/share/icloud-bridge/extension/` | Hardened HTTPS-only, top-frame-only Chrome extension (load unpacked once) |
| `/usr/share/icloud-bridge/plugin/` | Native Omarchy Quickshell bar widget |
| `/usr/share/applications/icloud-bridge.desktop` | Floating Omarchy TUI launcher (`TUI.float`) for `Super+Space` |
| `/usr/lib/systemd/user/icp-sync.{service,timer}` | Hardened 6-hour background vault sync unit (gated on `~/.config/icp`) |

---

## Install via Signed Pacman Repository (Recommended)

### 1. Import & Verify the Repository Signing Key
Download `icloud-bridge-repo.asc` from the [`pacman-repo` release](https://github.com/nepenth/icloud-bridge/releases/tag/pacman-repo), verify its fingerprint matches **`48B0D44B902E7C617C28771604193AAA23E45DBE`**, then trust it with `pacman-key`:

```bash
curl -fsSLO https://github.com/nepenth/icloud-bridge/releases/download/pacman-repo/icloud-bridge-repo.asc
gpg --show-keys --with-fingerprint icloud-bridge-repo.asc
sudo pacman-key --add icloud-bridge-repo.asc
sudo pacman-key --lsign-key 48B0D44B902E7C617C28771604193AAA23E45DBE
```

### 2. Add the Signed Repository to `/etc/pacman.conf`
Never use `TrustAll` for a keychain package — require valid GPG signatures on both database and packages:

```ini
[icloud-bridge]
SigLevel = Required
Server = https://github.com/nepenth/icloud-bridge/releases/download/pacman-repo
```

### 3. Install & Complete Per-User Omarchy Setup
```bash
sudo pacman -Syu icloud-bridge
icloud-bridge-omarchy-setup --enable-bar-widget
```

### 4. Load the Chrome Extension Once
1. Open Google Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select `/usr/share/icloud-bridge/extension`.
4. Chrome automatically derives the deterministic path-based Extension ID `bjdjhhckiephagmdhknfppialmgeeefg`, which is already authorized in `/etc/opt/chrome/native-messaging-hosts/org.icp.native.json` (no manual ID copy-pasting needed).

### 5. Set Up the Local Rootless Podman Anisette Service & Sign In
> [!IMPORTANT]
> As of late 2026, Apple rejects Android-APK Anisette providers (`Dadoum/anisette-v3-server` / `omnisette-server`) that advertise macOS client info, and `anisette-v3-server` disables TLS verification during provisioning.
>
> `icloud-bridge` does **not** redistribute `Sank6/Anisette-on-Wine` or any Apple/Microsoft binaries. Instead, `icloud-bridge-anisette-setup` compiles a local image on your own machine for personal use from digest-pinned `debian:trixie-slim` + pinned `Sank6/Anisette-on-Wine`, fetches & SHA-256-verifies official Microsoft Store iCloud (x64) DLLs directly from Microsoft's Delivery Optimization CDN, provisions CoreADI with Apple's SHA-256-verified Root CA, and installs a rootless Podman Quadlet (`127.0.0.1:6969`) in its own isolated `pasta` network namespace (`--host-lo-to-ns-lo,-T,none,-U,none`) — zero Wine packages on your host and zero host-network exposure.
>
> Password and 2FA copies from both the CLI TUI and the Chrome extension popup execute directly in the native host via `/usr/bin/wl-copy --sensitive --type text/plain` (detached session) with a detached 30-second SHA-256 auto-clear timer (passwords are excluded from clipboard managers and never returned to extension popup JavaScript during copy).

```bash
icloud-bridge-anisette-setup
icloud-bridge login
```

After signing in:
- Reload the extension in `chrome://extensions`.
- Open **iCloud Bridge** anytime from `Super+Space` (or right-click the bar icon).
- Browse or sync **Safari iCloud Bookmarks** via `icloud-bridge bookmarks --sync` (also refreshed automatically on `icp sync`) or open the full-tab **Sync Wizard...** from the **Bookmarks** tab in the Chrome extension popup for intelligent dry-run reconciliation, automatic Chrome backups, 3-way two-way Safari ↔ Chrome sync, and optional Chrome native Reading List sync.
- Future `sudo pacman -Syu` upgrades update the CLI, native host, launcher icons, and symlinked Omarchy bar widget automatically — no need to re-run `icloud-bridge-omarchy-setup`. (Click Reload in `chrome://extensions` if extension JS/icons changed.)

---

## Local Build from Source (Arch / Omarchy)

```bash
git clone https://github.com/nepenth/icloud-bridge.git
cd icloud-bridge
scripts/build-arch-package.sh
sudo pacman -U packaging/arch/icloud-bridge-*-any.pkg.tar.zst
```

For quick developer-checkout testing without `pacman`, [`omarchy/install-omarchy.sh`](install-omarchy.sh) remains available.

---

## Maintainer: Release Signing Key Setup

Create a dedicated GPG signing key (separate from personal GPG keys) and store it in the `production-release` GitHub Environment secrets:
- `PACMAN_GPG_PRIVATE_KEY`: armored private signing key (`gpg --armor --export-secret-keys <FPR>`)
- `PACMAN_GPG_PASSPHRASE`: passphrase for the signing key (optional if using a dedicated passphrase-free CI subkey)

Pushing a version tag matching `pyproject.toml` (e.g. `git tag v0.1.0 && git push origin v0.1.0`) triggers `.github/workflows/release.yml`, which runs all tests, builds the Arch package, smoke-tests installing it, signs the package + pacman DB with `repo-add -s`, verifies all signatures against the exported public key, publishes the versioned GitHub Release, and updates the fixed `pacman-repo` release.

### Optional: Hyprland Keybinding
To open the floating `iCloud Passwords` TUI on a hotkey (e.g., `Super+Shift+P`), add a binding to `~/.config/hypr/bindings.lua` launching `xdg-terminal-exec --app-id=TUI.float -e /usr/bin/icp show`.
