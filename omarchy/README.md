# Omarchy Linux + Chrome Integration (`omarchy-icloud-passwords`)

First-class Arch/Omarchy Linux packaging and desktop integration for [Omarchy Linux](https://omarchy.org/) (Arch + Hyprland + Quickshell + Google Chrome + GNOME Keyring).

## What the Arch Package Installs

The `arch=('any')` package `omarchy-icloud-passwords` uses Arch's native system Python libraries (`python-cryptography`, `python-pynacl`, `python-requests`, `python-secretstorage`) plus a vendored pure-Python `icp.auth._pysrp` module so Arch minor Python upgrades never break a bundled virtualenv.

| Path | Purpose |
|---|---|
| `/usr/bin/icp` | Isolated Python (`-I`) CLI launcher with `PYTHON*` env vars scrubbed |
| `/usr/bin/icp-omarchy-setup` | Idempotent per-user setup & upgrade helper (config, bar widget, user timer, extra browsers) |
| `/usr/lib/omarchy-icloud-passwords/` | Hardened `icp` package + isolated `icp-host` NativeMessagingHost launcher |
| `/etc/opt/chrome/native-messaging-hosts/org.icp.native.json` | Root-owned Chrome host manifest wired to the path-derived Extension ID (`gokleeciecmjoffdhnebkincgpfjeggp`) |
| `/etc/chromium/native-messaging-hosts/org.icp.native.json` | Root-owned Chromium host manifest wired to the same path-derived Extension ID |
| `/usr/share/omarchy-icloud-passwords/extension/` | Hardened HTTPS-only, top-frame-only Chrome extension (load unpacked once) |
| `/usr/share/omarchy-icloud-passwords/plugin/` | Native Omarchy Quickshell bar widget template |
| `/usr/share/applications/icloud-passwords.desktop` | Floating Omarchy TUI launcher (`TUI.float`) for `Super+Space` |
| `/usr/lib/systemd/user/icp-sync.{service,timer}` | Hardened 6-hour background vault sync unit (gated on `~/.config/icp`) |

---

## Install via Signed Pacman Repository (Recommended)

### 1. Import & Verify the Repository Signing Key
Download `omarchy-icloud-passwords-repo.asc` from the [`pacman-repo` release](https://github.com/nepenth/omarchy-icloud-passwords/releases/tag/pacman-repo), verify its fingerprint matches **`48B0D44B902E7C617C28771604193AAA23E45DBE`**, then trust it with `pacman-key`:

```bash
curl -fsSLO https://github.com/nepenth/omarchy-icloud-passwords/releases/download/pacman-repo/omarchy-icloud-passwords-repo.asc
gpg --show-keys --with-fingerprint omarchy-icloud-passwords-repo.asc
sudo pacman-key --add omarchy-icloud-passwords-repo.asc
sudo pacman-key --lsign-key 48B0D44B902E7C617C28771604193AAA23E45DBE
```

### 2. Add the Signed Repository to `/etc/pacman.conf`
Never use `TrustAll` for a keychain package — require valid GPG signatures on both database and packages:

```ini
[omarchy-icloud-passwords]
SigLevel = Required
Server = https://github.com/nepenth/omarchy-icloud-passwords/releases/download/pacman-repo
```

### 3. Install & Complete Per-User Omarchy Setup
```bash
sudo pacman -Syu omarchy-icloud-passwords
icp-omarchy-setup --enable-bar-widget
```

### 4. Load the Chrome Extension Once
1. Open Google Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right).
3. Click **Load unpacked** and select `/usr/share/omarchy-icloud-passwords/extension`.
4. Chrome automatically derives the deterministic path-based Extension ID `gokleeciecmjoffdhnebkincgpfjeggp`, which is already authorized in `/etc/opt/chrome/native-messaging-hosts/org.icp.native.json` (no manual ID copy-pasting needed).

### 5. Configure a Local Windows-ADI Anisette Server & Sign In
> [!IMPORTANT]
> As of late 2026, Apple rejects Android-APK Anisette providers (`Dadoum/anisette-v3-server` / `omnisette-server`) that advertise macOS client info, and `anisette-v3-server` disables TLS verification during provisioning. For that reason, `omarchy-icloud-passwords` does **not** bundle `anisette-v3-server`.

Run a local Windows-ADI Anisette server on loopback (e.g., [`Sank6/Anisette-on-Wine`](https://github.com/Sank6/Anisette-on-Wine) bound to `127.0.0.1:6969`), then point `icp` at it and sign in once:

```bash
icp config --anisette-url http://127.0.0.1:6969
icp login
```

After signing in:
- Reload the extension in `chrome://extensions`.
- Open **iCloud Passwords** anytime from `Super+Space` (or right-click the bar icon).
- Future `sudo pacman -Syu` upgrades update the CLI, native host, launcher icons, and symlinked Omarchy bar widget automatically — no need to re-run `icp-omarchy-setup`. (Click Reload in `chrome://extensions` if extension JS/icons changed.)

---

## Local Build from Source (Arch / Omarchy)

```bash
git clone https://github.com/nepenth/omarchy-icloud-passwords.git
cd omarchy-icloud-passwords
scripts/build-arch-package.sh
sudo pacman -U packaging/arch/omarchy-icloud-passwords-*-any.pkg.tar.zst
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
