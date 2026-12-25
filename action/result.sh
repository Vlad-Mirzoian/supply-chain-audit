#!/usr/bin/env bash
# Ends the job with the exit code of ssca scan and says what it means.
case "$SSCA_EXIT_CODE" in
  0) echo "ssca: $SSCA_VERDICT"; exit 0 ;;
  1) text="the policy is violated, see the summary of the job" ;;
  2) text="the analysis is incomplete, the summary of the job has the reasons" ;;
  *) text="the audit did not run, see the log of the step Audit" ;;
esac
echo "::error title=ssca: $SSCA_VERDICT::$text"
exit "${SSCA_EXIT_CODE:-1}"
