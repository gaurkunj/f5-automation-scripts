#!/bin/bash
# Adds the daily/weekly/monthly jobs to root's crontab, keeping F5's own system jobs.
# Re-running it replaces our lines instead of adding duplicates.
DIR="$(cd "$(dirname "$0")" && pwd)"
chmod 700 "$DIR"/run_*.sh "$DIR"/install_cron.sh 2>/dev/null
[ -f "$DIR/f5tools.env" ] || { echo "Create f5tools.env first: cp f5tools.env.example f5tools.env"; exit 1; }
chmod 600 "$DIR/f5tools.env"
( crontab -l 2>/dev/null | grep -v -E "f5_tools/run_(daily|weekly|monthly)\.sh"
  echo "0 7 * * * $DIR/run_daily.sh"
  echo "0 8 * * 1 $DIR/run_weekly.sh"
  echo "30 8 1 * * $DIR/run_monthly.sh" ) | crontab -
echo "Installed. Current crontab:"; crontab -l
