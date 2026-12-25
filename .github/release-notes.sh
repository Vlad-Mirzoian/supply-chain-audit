#!/usr/bin/env bash
# Prints the section of a version in CHANGELOG.md as the text of its release.
# Usage: .github/release-notes.sh VERSION (1.5.1, without v)
# GitHub keeps line breaks in the text of a release and does not resolve
# relative links there, so wrapped lines are joined and links made absolute.
set -euo pipefail
v=$1
repo=https://github.com/Vlad-Mirzoian/supply-chain-audit
cd "$(dirname "${BASH_SOURCE[0]}")/.."
text=$(awk -v head="## [$v] - " '
  index($0, head) == 1 { on = 1; next }
  on && (/^## / || /^\[[^]]+\]: /) { exit }
  !on { next }
  /^$/ || /^#/ || /^- / { if (line != "") print line; line = ""; if (/^$/ || /^#/) { print; next } }
  { sub(/^ +/, ""); line = (line == "" ? $0 : line " " $0) }
  END { if (line != "") print line }' CHANGELOG.md |
  sed -E "s#\]\(([A-Za-z][A-Za-z0-9_./-]*\.md)#](${repo}/blob/v$v/\1#g")
[ -n "${text//[[:space:]]/}" ] || { echo "CHANGELOG.md has no text for version $v" >&2; exit 1; }
printf '%s\n' "$text" | sed '/./,$!d'
printf '\n**All changes:** %s\n' "$(sed -n "s/^\[$v\]: //p" CHANGELOG.md)"
