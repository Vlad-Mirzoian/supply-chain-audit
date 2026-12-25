#!/usr/bin/env bash
# Builds the release binaries of a version into a directory, with SHA256SUMS.
# Usage: action/build.sh VERSION DIR
# The commit is not recorded in them (-buildvcs=false): the same source gives
# the same files, and their checksums can be part of the repository.
set -euo pipefail
v=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# "go install" does not use the flags below, it takes the version from the source
grep -qx "var Version = \"$v\"" cmd/ssca/cli.go || { echo "cmd/ssca/cli.go does not have version $v" >&2; exit 1; }
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${t%/*}; arch=${t#*/}; ext=""
  if [ "$os" = windows ]; then ext=.exe; fi
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -buildvcs=false -trimpath -ldflags "-s -w -X main.Version=$v" \
    -o "$out/ssca_${v}_${os}_${arch}${ext}" ./cmd/ssca
done
(cd "$out" && sha256sum ssca_"$v"_* > SHA256SUMS)
cat "$out/SHA256SUMS"
