#!/usr/bin/env bash
# Generate a GPG-signed Arch pacman repository for omarchy-icloud-passwords.
#
# Signing is REQUIRED by default (SigLevel = Required).
# Supply PACMAN_GPG_PRIVATE_KEY (armored private key) and optional PACMAN_GPG_PASSPHRASE.
# Pass --unsigned-local ONLY for local developer smoke tests (never in release CI).
set -euo pipefail

repo_name="${ICP_PACMAN_REPO_NAME:-omarchy-icloud-passwords}"
unsigned_local=0
positional=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --unsigned-local)
      unsigned_local=1
      shift
      ;;
    -h|--help)
      sed -n '2,7p' "$0"
      exit 0
      ;;
    *)
      positional+=("$1")
      shift
      ;;
  esac
done

# Fail closed on missing signing key before touching disk or reading packages.
if [[ "${unsigned_local}" -eq 0 && -z "${PACMAN_GPG_PRIVATE_KEY:-}" ]]; then
  printf 'error: PACMAN_GPG_PRIVATE_KEY is required for signed pacman repository builds\n' >&2
  exit 1
fi

if ! command -v repo-add >/dev/null 2>&1; then
  printf 'error: repo-add is required (install pacman on Arch runners)\n' >&2
  exit 1
fi

root_dir="$(realpath -e "$(dirname "${BASH_SOURCE[0]}")/..")"
expected_pkg_dir="${root_dir}/packaging/arch"
req_pkg_dir="${positional[0]:-packaging/arch}"
req_out_dir="${positional[1]:-dist/pacman-repo}"

package_dir="$(realpath -m "${root_dir}/${req_pkg_dir}")"
output_dir="$(realpath -m "${root_dir}/${req_out_dir}")"

# Restrict PKGBUILD sourcing strictly to packaging/arch and keep output_dir inside the repo.
if [[ "${package_dir}" != "${expected_pkg_dir}" ]]; then
  printf 'error: refusing package_dir outside %s (got %s)\n' "${expected_pkg_dir}" "${package_dir}" >&2
  exit 1
fi
if [[ "${output_dir}" != "${root_dir}/"* || "${output_dir}" == "${root_dir}" ]]; then
  printf 'error: refusing output_dir outside repository root (%s)\n' "${output_dir}" >&2
  exit 1
fi

startdir="${package_dir}"
# shellcheck source=/dev/null
source "${package_dir}/PKGBUILD"

pkg_arch="${arch[0]}"
package_file="${package_dir}/${pkgname}-${pkgver}-${pkgrel}-${pkg_arch}.pkg.tar.zst"
if [[ ! -f "${package_file}" ]]; then
  printf 'error: expected package not found: %s\n' "${package_file}" >&2
  printf 'Run scripts/build-arch-package.sh first.\n' >&2
  exit 1
fi

rm -rf "${output_dir}"
mkdir -p "${output_dir}"
pkg_base="$(basename "${package_file}")"
cp "${package_file}" "${output_dir}/${pkg_base}"

if [[ "${unsigned_local}" -eq 1 ]]; then
  printf '[pacman-repo] WARNING: building UNSIGNED local smoke-test repo (never publish)\n' >&2
  (
    cd "${output_dir}"
    repo-add "${repo_name}.db.tar.gz" "${pkg_base}"
    rm -f "${repo_name}.db" "${repo_name}.files"
    cp "${repo_name}.db.tar.gz" "${repo_name}.db"
    cp "${repo_name}.files.tar.gz" "${repo_name}.files"
  )
  printf '[pacman-repo] wrote unsigned local repo in %s\n' "${output_dir}"
  exit 0
fi

gpg_home="$(mktemp -d)"
verify_home="$(mktemp -d)"
chmod 700 "${gpg_home}" "${verify_home}"
cleanup() {
  gpgconf --homedir "${gpg_home}" --kill gpg-agent >/dev/null 2>&1 || true
  rm -rf "${gpg_home}" "${verify_home}"
}
trap cleanup EXIT

{
  echo "batch"
  echo "yes"
  echo "pinentry-mode loopback"
  echo "digest-algo SHA256"
} > "${gpg_home}/gpg.conf"
chmod 600 "${gpg_home}/gpg.conf"

if [[ -n "${PACMAN_GPG_PASSPHRASE:-}" ]]; then
  printf '%s' "${PACMAN_GPG_PASSPHRASE}" > "${gpg_home}/passphrase"
  chmod 600 "${gpg_home}/passphrase"
  echo "passphrase-file ${gpg_home}/passphrase" >> "${gpg_home}/gpg.conf"
fi

printf '%s\n' "${PACMAN_GPG_PRIVATE_KEY}" | gpg --homedir "${gpg_home}" --import --quiet

key_fpr="$(
  gpg --homedir "${gpg_home}" --list-secret-keys --with-colons \
    | awk -F: '$1 == "fpr" { print $10; exit }'
)"
if [[ -z "${key_fpr}" ]]; then
  printf 'error: failed to read imported GPG signing key fingerprint\n' >&2
  exit 1
fi

gpg --homedir "${gpg_home}" --armor --export "${key_fpr}" > "${output_dir}/${repo_name}-repo.asc"

(
  cd "${output_dir}"
  # Detached binary signature for the package itself.
  GNUPGHOME="${gpg_home}" gpg --detach-sign --no-armor -u "${key_fpr}" -o "${pkg_base}.sig" "${pkg_base}"

  # Signed pacman database and files database (repo-add signs .db.tar.gz and .files.tar.gz).
  GNUPGHOME="${gpg_home}" GPGKEY="${key_fpr}" repo-add -s -v -k "${key_fpr}" "${repo_name}.db.tar.gz" "${pkg_base}"

  # Pacman fetches ${repo_name}.db (+ .db.sig) and ${repo_name}.files (+ .files.sig);
  # GitHub Releases do not preserve symlinks, so ship concrete copies with matching signatures.
  rm -f "${repo_name}.db" "${repo_name}.db.sig" "${repo_name}.files" "${repo_name}.files.sig"
  cp "${repo_name}.db.tar.gz" "${repo_name}.db"
  cp "${repo_name}.db.tar.gz.sig" "${repo_name}.db.sig"
  cp "${repo_name}.files.tar.gz" "${repo_name}.files"
  cp "${repo_name}.files.tar.gz.sig" "${repo_name}.files.sig"
)

# Verify every signature against ONLY the exported public key in a clean GNUPGHOME.
gpg --homedir "${verify_home}" --import --quiet "${output_dir}/${repo_name}-repo.asc"
for artifact in \
  "${pkg_base}" \
  "${repo_name}.db.tar.gz" \
  "${repo_name}.db" \
  "${repo_name}.files.tar.gz" \
  "${repo_name}.files"
do
  gpg --homedir "${verify_home}" --verify "${output_dir}/${artifact}.sig" "${output_dir}/${artifact}" >/dev/null 2>&1
done

printf '[pacman-repo] wrote GPG-signed repo (%s) in %s with %s\n' "${key_fpr}" "${output_dir}" "${pkg_base}"
