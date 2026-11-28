#!/bin/bash
# Daily read-only checks posted to Google Chat (07:00).
. "$(dirname "$0")/run_common.sh"
report "health"            --issues-only -- python 15_daily_health.py
report "pools down"        --issues-only -- python 07_pool_status.py
report "WAF top requests"                -- python 03_top_requests.py --top 10 --max 1000
report "DoS last 24h"                    -- python 11_dos_report.py --range now-1d --top 10
