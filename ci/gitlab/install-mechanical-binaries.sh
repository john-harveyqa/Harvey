#!/usr/bin/env bash
set -euo pipefail

readonly semgrep_version=1.173.0
readonly trufflehog_version=3.97.0
readonly osv_version=2.3.8
readonly gitleaks_version=8.30.1
readonly bin_dir="${HARVEY_TOOL_BIN:-$CI_PROJECT_DIR/.harvey-tools/bin}"
# The release assets are kept here, apart from the extracted binaries, so a GitLab cache can carry them
# from one job to the next (GitLab #1809). Every file in it is trusted only after its SHA-256 matches
# the pin below, so a stale, truncated or tampered cache entry is discarded and downloaded again.
readonly download_dir="${HARVEY_TOOL_DOWNLOADS:-${bin_dir%/bin}/downloads}"
# SHA-256 of each pinned asset. MEASURED 2026-11-21 by downloading all six and comparing with the
# checksums file each project publishes beside the release (trufflehog_3.97.0_checksums.txt,
# osv-scanner_SHA256SUMS, gitleaks_8.30.1_checksums.txt): every one matched. Bumping a version means
# re-deriving its two hashes from the new release; a stale hash fails the job loud, never silently.
case "$(uname -m)" in
  x86_64)
    trufflehog_arch=amd64; trufflehog_sha256=62224de2f9dd7cd418800feb953760a302ed2f82a7c547fe1146a4874fb179e4
    osv_arch=amd64; osv_sha256=bc98e15319ed0d515e3f9235287ba53cdc5535d576d24fd573978ecfe9ab92dc
    gitleaks_arch=x64; gitleaks_sha256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
  aarch64|arm64)
    trufflehog_arch=arm64; trufflehog_sha256=f48f57e3d4343377865b1b64653f96d381d61a7792d89d026e85524732039fde
    osv_arch=arm64; osv_sha256=8158b18edd2d03b1a30d905ca91b032bc62262167be8f206c27114f08823e27c
    gitleaks_arch=arm64; gitleaks_sha256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
  *) printf 'Unsupported Linux architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "$bin_dir" "$download_dir"

# fetch_asset: the retry, cache and checksum rules every download below goes through (GitLab #1809).
source "${BASH_SOURCE[0]%/*}/fetch-release-asset.sh"

python3 -m venv "${bin_dir%/bin}/semgrep-venv"
"${bin_dir%/bin}/semgrep-venv/bin/pip" install "semgrep==$semgrep_version"
ln -sf "${bin_dir%/bin}/semgrep-venv/bin/semgrep" "$bin_dir/semgrep"

trufflehog_asset="trufflehog_${trufflehog_version}_linux_${trufflehog_arch}.tar.gz"
fetch_asset "https://github.com/trufflesecurity/trufflehog/releases/download/v${trufflehog_version}/trufflehog_${trufflehog_version}_linux_${trufflehog_arch}.tar.gz" \
  "$download_dir/$trufflehog_asset" "$trufflehog_sha256"
tar -xz -C "$bin_dir" -f "$download_dir/$trufflehog_asset" trufflehog
osv_asset="osv-scanner_${osv_version}_linux_${osv_arch}"
fetch_asset "https://github.com/google/osv-scanner/releases/download/v${osv_version}/osv-scanner_linux_${osv_arch}" \
  "$download_dir/$osv_asset" "$osv_sha256"
cp -f -- "$download_dir/$osv_asset" "$bin_dir/osv-scanner"
gitleaks_asset="gitleaks_${gitleaks_version}_linux_${gitleaks_arch}.tar.gz"
fetch_asset "https://github.com/gitleaks/gitleaks/releases/download/v${gitleaks_version}/gitleaks_${gitleaks_version}_linux_${gitleaks_arch}.tar.gz" \
  "$download_dir/$gitleaks_asset" "$gitleaks_sha256"
tar -xz -C "$bin_dir" -f "$download_dir/$gitleaks_asset" gitleaks
chmod +x "$bin_dir/osv-scanner"
export PATH="$bin_dir:$PATH"

for binary in semgrep trufflehog osv-scanner gitleaks; do
  test -x "$bin_dir/$binary"
  "$bin_dir/$binary" --version >/dev/null 2>&1 || "$bin_dir/$binary" version >/dev/null 2>&1
done
test "$(trufflehog --version 2>&1)" = "trufflehog $trufflehog_version"
printf 'Mechanical binaries installed and executable in %s\n' "$bin_dir"
