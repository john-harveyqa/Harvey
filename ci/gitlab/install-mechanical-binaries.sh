#!/usr/bin/env bash
set -euo pipefail

readonly semgrep_version=1.173.0
readonly trufflehog_version=3.97.0
readonly osv_version=2.3.8
readonly gitleaks_version=8.30.1
readonly bin_dir="${HARVEY_TOOL_BIN:-$CI_PROJECT_DIR/.harvey-tools/bin}"
case "$(uname -m)" in
  x86_64) trufflehog_arch=amd64; osv_arch=amd64; gitleaks_arch=x64 ;;
  aarch64|arm64) trufflehog_arch=arm64; osv_arch=arm64; gitleaks_arch=arm64 ;;
  *) printf 'Unsupported Linux architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
mkdir -p "$bin_dir"

python3 -m venv "${bin_dir%/bin}/semgrep-venv"
"${bin_dir%/bin}/semgrep-venv/bin/pip" install "semgrep==$semgrep_version"
ln -sf "${bin_dir%/bin}/semgrep-venv/bin/semgrep" "$bin_dir/semgrep"

curl --fail --silent --show-error --location \
  "https://github.com/trufflesecurity/trufflehog/releases/download/v${trufflehog_version}/trufflehog_${trufflehog_version}_linux_${trufflehog_arch}.tar.gz" \
  | tar -xz -C "$bin_dir" trufflehog
curl --fail --silent --show-error --location --output "$bin_dir/osv-scanner" \
  "https://github.com/google/osv-scanner/releases/download/v${osv_version}/osv-scanner_linux_${osv_arch}"
curl --fail --silent --show-error --location \
  "https://github.com/gitleaks/gitleaks/releases/download/v${gitleaks_version}/gitleaks_${gitleaks_version}_linux_${gitleaks_arch}.tar.gz" \
  | tar -xz -C "$bin_dir" gitleaks
chmod +x "$bin_dir/osv-scanner"
export PATH="$bin_dir:$PATH"

for binary in semgrep trufflehog osv-scanner gitleaks; do
  test -x "$bin_dir/$binary"
  "$bin_dir/$binary" --version >/dev/null 2>&1 || "$bin_dir/$binary" version >/dev/null 2>&1
done
test "$(trufflehog --version 2>&1)" = "trufflehog $trufflehog_version"
printf 'Mechanical binaries installed and executable in %s\n' "$bin_dir"
