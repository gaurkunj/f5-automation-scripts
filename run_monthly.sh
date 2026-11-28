#!/bin/bash
# Monthly read-only checks (1st of the month, 08:30).
. "$(dirname "$0")/run_common.sh"
report "unused objects"     -- python 09_unused_objects.py
report "signature status"   -- python 05_signature_status.py
report "WAF policy report"  -- python 01_waf_policy_report.py
