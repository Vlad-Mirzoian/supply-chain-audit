#!/usr/bin/env bash
# Runs ssca scan with the inputs of the action. The step does not fail, so that
# the reports are uploaded; result.sh ends the job with the exit code.
set -eo pipefail

flags=(--out "$RUNNER_TEMP/ssca-report" --cache "$RUNNER_TEMP/ssca-cache")
case "$SSCA_RECURSIVE" in
  true) flags+=(--recursive) ;;
  false) ;;
  *) echo "::error title=ssca::input recursive: true or false expected, not $SSCA_RECURSIVE"; exit 1 ;;
esac
if [ -n "$SSCA_POLICY" ]; then flags+=(--policy "$SSCA_POLICY"); fi
read -r -a more <<< "$(tr '\r\n' '  ' <<< "$SSCA_ARGS")"

rm -rf "$RUNNER_TEMP/ssca-report"
code=0
ssca scan "${flags[@]}" ${more[@]+"${more[@]}"} "$SSCA_PATH" || code=$?
case $code in
  0) verdict=PASS ;;
  1) verdict=FAIL ;;
  2) verdict=INCOMPLETE ;;
  *) verdict=ERROR ;;
esac
{
  echo "verdict=$verdict"
  echo "exit-code=$code"
  if [ -f "$RUNNER_TEMP/ssca-report/findings.sarif" ]; then echo "report=$RUNNER_TEMP/ssca-report"; fi
} >> "$GITHUB_OUTPUT"
