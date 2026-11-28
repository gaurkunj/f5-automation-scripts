#!/bin/bash
# Weekly read-only checks (Monday 08:00).
. "$(dirname "$0")/run_common.sh"
report "certs expiring 30d"  --issues-only -- python 08_cert_expiry.py --days 30
report "HA pair drift"  --issues-only -- python 14_ha_diff.py --peer "$PEER_IP"
report "WAF blocking readiness"            -- python 02_blocking_readiness.py --max 1000
report "security profile gaps"             -- python 12_profile_audit.py --only-issues
