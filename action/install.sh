#!/usr/bin/env bash
# Installs the ssca release that belongs to this version of the action. The
# checksums are part of the action (action/SHA256SUMS), not of the release, so
# a workflow that pins the action to a commit pins the program as well.
set -euo pipefail

fail() { echo "::error title=ssca::$1"; exit 1; }

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin="$RUNNER_TEMP/ssca-bin"
ext=""
case "$RUNNER_OS" in
  Linux) os=linux ;;
  macOS) os=darwin ;;
  Windows) os=windows; ext=.exe ;;
  *) fail "no ssca release for $RUNNER_OS" ;;
esac
mkdir -p "$bin"

if [ -n "${SSCA_BINARY:-}" ]; then
  cp "$SSCA_BINARY" "$bin/ssca$ext"
else
  case "$RUNNER_ARCH" in
    X64) arch=amd64 ;;
    ARM64) arch=arm64 ;;
    *) arch=$RUNNER_ARCH ;;
  esac
  read -r want name < <(grep "_${os}_${arch}${ext}\$" "$here/SHA256SUMS" || echo) || true
  [ -n "${name:-}" ] || fail "no ssca release for $RUNNER_OS $RUNNER_ARCH"
  version=${name#ssca_}
  version=${version%%_*}
  curl --proto '=https' --tlsv1.2 -sSfL --retry 3 -o "$bin/ssca$ext" \
    "https://github.com/Vlad-Mirzoian/supply-chain-audit/releases/download/v$version/$name" ||
    fail "$name could not be downloaded"
  if command -v sha256sum > /dev/null; then
    got=$(sha256sum < "$bin/ssca$ext")
  else
    got=$(shasum -a 256 < "$bin/ssca$ext")
  fi
  if [ "${got%% *}" != "$want" ]; then
    rm -f "$bin/ssca$ext"
    fail "$name has the SHA-256 ${got%% *}, expected $want"
  fi
fi
chmod +x "$bin/ssca$ext"
"$bin/ssca$ext" version
echo "$bin" >> "$GITHUB_PATH"
