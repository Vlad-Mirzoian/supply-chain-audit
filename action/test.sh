#!/usr/bin/env bash
# Tests the scripts of the action without GitHub: a fake curl serves the
# release from a directory. Usage: action/test.sh SSCA (a built program)
set -uo pipefail
ssca=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/action" "$t/fake" "$t/release"
cp "$here"/*.sh "$t/action"
cp "$ssca" "$t/release/ssca_9.9.9_linux_amd64"
cp "$ssca" "$t/release/ssca_9.9.9_darwin_arm64"
(cd "$t/release" && sha256sum ssca_*) > "$t/action/SHA256SUMS"
cat > "$t/fake/curl" <<'F'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift ;; https://*) url=$1 ;; esac
  shift
done
echo "$url" > "$FAKE/url"
cp "$FAKE/release/$(basename "$url")" "$out"
F
chmod +x "$t/fake/curl"
bad=0
check() { # NAME EXPECTED-CODE EXPECTED-TEXT CODE TEXT
  if [ "$2" = "$4" ] && grep -qF -- "$3" <<< "$5"; then echo "ok    $1"; else echo "FAIL  $1: code $4, expected $2 and \"$3\":"; echo "$5"; bad=1; fi
}
install() { # OS ARCH [BINARY]
  rm -rf "$t/tmp"; mkdir -p "$t/tmp"
  env FAKE="$t" PATH="$t/fake:$PATH" RUNNER_OS="$1" RUNNER_ARCH="$2" SSCA_BINARY="${3:-}" RUNNER_TEMP="$t/tmp" GITHUB_PATH="$t/tmp/path" \
    bash "$t/action/install.sh" 2>&1
}
out=$(install Linux X64); check "install" 0 "ssca " $? "$out"
check "install: address" 0 "/releases/download/v9.9.9/ssca_9.9.9_linux_amd64" 0 "$(cat "$t/url")"
check "install: PATH" 0 "$t/tmp/ssca-bin" 0 "$(cat "$t/tmp/path")"
out=$(install Linux S390X); check "install: no such platform" 1 "no ssca release for Linux S390X" $? "$out"
out=$(install Linux X64 "$ssca"); check "install: own binary" 0 "ssca " $? "$out"
echo x >> "$t/release/ssca_9.9.9_linux_amd64"
want=$(grep linux "$t/action/SHA256SUMS" | cut -c1-64)
out=$(install Linux X64); check "install: changed file" 1 "expected $want" $? "$out"
check "install: changed file is removed" 0 "gone" 0 "$([ -e "$t/tmp/ssca-bin/ssca" ] || echo gone)"
# macOS: without sha256sum the script takes shasum
mkdir "$t/mac"
for c in bash env cat cp rm mkdir chmod dirname basename grep shasum perl; do p=$(command -v "$c") && ln -s "$p" "$t/mac/$c"; done
if [ -e "$t/mac/shasum" ]; then
  mv "$t/fake/curl" "$t/mac/curl"
  mkdir -p "$t/tmp"
  out=$(env -i HOME="$HOME" FAKE="$t" PATH="$t/mac" RUNNER_OS=macOS RUNNER_ARCH=ARM64 RUNNER_TEMP="$t/tmp" GITHUB_PATH="$t/tmp/path" "$t/mac/bash" "$t/action/install.sh" 2>&1)
  check "install: shasum" 0 "ssca " $? "$out"
fi

# the scan itself: offline and without data, so that only the lockfiles count
scan() { # DIR RECURSIVE ARGS
  rm -rf "$t/tmp/ssca-report" "$t/tmp/out"
  (cd "$1" && env PATH="$t/bin:$PATH" RUNNER_TEMP="$t/tmp" GITHUB_OUTPUT="$t/tmp/out" SSCA_PATH=. SSCA_RECURSIVE="$2" SSCA_POLICY="$4" SSCA_ARGS="$3" \
    bash "$t/action/scan.sh" 2>&1)
}
mkdir -p "$t/bin" "$t/tmp" "$t/repo/api" "$t/empty"
cp "$ssca" "$t/bin/ssca"
echo '{"name":"app","version":"1.0.0"}' > "$t/repo/package.json"
echo '{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"}}}' > "$t/repo/package-lock.json"
touch "$t/repo/api/Cargo.lock"
printf 'extends: builtin\nthresholds:\n  incomplete_analysis: warn\n' > "$t/policy file.yaml"
out=$(scan "$t/repo" true "--offline --no-metadata" ""); check "scan: the step does not fail" 0 "INCOMPLETE" $? "$out"
check "scan: outputs" 0 "verdict=INCOMPLETE exit-code=2 report=$t/tmp/ssca-report" 0 "$(tr '\n' ' ' < "$t/tmp/out")"
check "scan: recursive" 0 repository.json 0 "$(ls "$t/tmp/ssca-report")"
out=$(scan "$t/repo" false $'--offline\n--no-metadata' "$t/policy file.yaml"); check "scan: policy with a space, flags on two lines" 0 "PASS" $? "$out"
check "scan: one directory" 0 report.json 0 "$(ls "$t/tmp/ssca-report")"
out=$(scan "$t/repo" yes "" ""); check "scan: wrong input" 1 "true or false expected" $? "$out"
out=$(scan "$t/empty" true "--offline" ""); check "scan: no project" 0 "no supported project files" $? "$out"
check "scan: error, no report" 0 "verdict=ERROR exit-code=3 |" 0 "$(tr '\n' ' ' < "$t/tmp/out")|"
for x in "0 PASS ssca: PASS" "1 FAIL the policy is violated" "2 INCOMPLETE the analysis is incomplete" "3 ERROR the audit did not run"; do
  read -r code verdict text <<< "$x"
  out=$(SSCA_EXIT_CODE=$code SSCA_VERDICT=$verdict bash "$t/action/result.sh"); check "result: $verdict" "$code" "$text" $? "$out"
done
out=$(SSCA_EXIT_CODE='' SSCA_VERDICT='' bash "$t/action/result.sh"); check "result: no scan" 1 "did not run" $? "$out"
# "go install" reports the version of the source, the action downloads that of its list
version=$(sed -n 's/^var Version = "\(.*\)"$/\1/p' "$here/../cmd/ssca/cli.go")
check "version: the source and the checksums of the action agree" 0 "5 of 5" 0 \
  "$(grep -c "  ssca_${version}_" "$here/SHA256SUMS") of $(wc -l < "$here/SHA256SUMS" | tr -d ' ')"
out=$("$here/../.github/release-notes.sh" "$version" 2>&1); check "version: the changelog has it" 0 "/compare/" $? "$out"
exit $bad
