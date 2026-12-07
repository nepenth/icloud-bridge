#!/usr/bin/env bash
# Build the omarchy-icloud-passwords Arch package via makepkg.
# Works both locally as a normal user and inside an Arch CI container running as root.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg_dir="${repo_root}/packaging/arch"

if [[ "${EUID}" -eq 0 ]]; then
  if ! id -u builder >/dev/null 2>&1; then
    useradd --system --create-home --home-dir /var/lib/builder --shell /usr/bin/nologin builder
  fi
  builder_home="$(getent passwd builder | cut -d: -f6)"
  # Grant builder write access ONLY to packaging/arch (never .git or unrelated repo files),
  # and run makepkg with a scrubbed environment so CI secrets like GITHUB_TOKEN are not exposed.
  chown -R builder:builder "${pkg_dir}"
  chmod a+rX "${repo_root}" "${repo_root}/packaging"
  env -i \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    HOME="${builder_home}" \
    LANG="C.UTF-8" \
    runuser -u builder -- bash -c 'cd "$1" && exec makepkg -f --noconfirm' _ "${pkg_dir}"
else
  (
    cd "${pkg_dir}"
    makepkg -f --noconfirm
  )
fi
