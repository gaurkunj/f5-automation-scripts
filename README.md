# F5 BIG-IP Toolkit

21 Python scripts for day-to-day F5 BIG-IP LTM and Advanced WAF work: health checks,
WAF reports, certificate expiry, HA drift, DoS reports, and safe change helpers.
Each script has its own short video on my YouTube channel (links in the table below).

- Runs **on the F5 itself** (bash shell) with the Python that ships with TMOS. Nothing to install.
- Uses the **iControl REST API** through curl. The password goes to curl on stdin, so it never shows in the process list.
- Read-only scripts are safe any time. Scripts that change config **do a dry run unless you add `--apply`**.
- Optional: post results to **Google Chat** and schedule them with cron.

> Use at your own risk. Try every script in a lab or on a test policy first, especially the ones that change config.
> Take a snapshot (script 13) before any change.

## Quick start

```bash
# from your PC
git clone https://github.com/gaurkunj/f5-automation-scripts.git
scp -r f5-automation-scripts admin@<f5-mgmt-ip>:/shared/

# on the F5 (bash)
cd /shared/f5-automation-scripts
python 15_daily_health.py          # asks for user and password
python 15_daily_health.py -h       # every script has -h
```

To avoid typing credentials for every run in one session:

```bash
read -p "User: " F5_USER; read -s -p "Password: " F5_PASS; echo; export F5_USER F5_PASS
# ... run scripts ...
unset F5_USER F5_PASS
```

`/shared` survives software upgrades; `/var/tmp` may not. CSV output goes to `/var/tmp/f5tools_out/`.
To run from a Linux jump host instead of the F5, add `--host <f5-mgmt-ip>` to any script.

## Scripts

### Read-only

| # | Script | What it does | Video |
|---|---|---|---|
| 01 | `01_waf_policy_report.py` | Every WAF policy: mode, staging, attached VIPs, policies with no VIP | [Watch](VIDEO_01) |
| 02 | `02_blocking_readiness.py` | For transparent policies: would-be blocks, violations, top IPs, staged signatures | [Watch](VIDEO_02) |
| 03 | `03_top_requests.py` | Top client IPs, URLs, violations and attack types from the WAF request log | [Watch](VIDEO_03) |
| 04 | `04_support_id_lookup.py <id>` | Why a request was blocked, from the support ID on the block page | [Watch](VIDEO_04) |
| 05 | `05_signature_status.py` | Installed signature update and signatures still in staging per policy | [Watch](VIDEO_05) |
| 06 | `06_vip_inventory.py` | Every VIP: destination, status, pool, members, iRules, WAF, DoS, SSL, logging, SNAT | [Watch](VIDEO_06) |
| 07 | `07_pool_status.py` | Pool members down, disabled or forced offline, with the monitor reason | [Watch](VIDEO_07) |
| 08 | `08_cert_expiry.py` | Certificates, days left, and which profiles and VIPs use them | [Watch](VIDEO_08) |
| 09 | `09_unused_objects.py` | Unused pools, iRules, data groups, monitors, SSL profiles and nodes | [Watch](VIDEO_09) |
| 10 | `10_vip_connections.py <vip-ip>` | Live connections to a VIP and the top client IPs | [Watch](VIDEO_10) |
| 11 | `11_dos_report.py` | Application DoS attacks from avrd.log plus top IPs from DoS analytics | [Watch](VIDEO_11) |
| 12 | `12_profile_audit.py` | VIPs missing WAF, DoS, logging, HTTP or client-SSL profiles | [Watch](VIDEO_12) |
| 13 | `13_pre_change_snapshot.py --name x` | UCS backup plus text copies of the config (writes files only) | [Watch](VIDEO_13) |
| 14 | `14_ha_diff.py --peer <other-unit-ip>` | Object-by-object differences between the two HA units | [Watch](VIDEO_14) |
| 15 | `15_daily_health.py` | Ten checks: version, failover, sync, disk, memory, UCS age, VIPs/pools down, certs, WAF staging | [Watch](VIDEO_15) |
| 20 | `20_qkview.py [--case C123]` | Generate a qkview for F5 support / iHealth (free-space check, low priority, MD5) | [Watch](VIDEO_20) |

### Change config (dry run unless `--apply`)

| # | Script | What it does | Video |
|---|---|---|---|
| 16 | `16_pool_member_toggle.py <ip> disable\|offline\|enable` | Drain or enable a server in every pool it is in | [Watch](VIDEO_16) |
| 17 | `17_waf_mode_change.py --mode blocking --policies ...` | Move WAF policies between transparent and blocking, then apply | [Watch](VIDEO_17) |
| 18 | `18_ip_list_add.py datagroup\|waf <name> --ips ...` | Add or remove IPs in a data group or a WAF policy's IP exceptions | [Watch](VIDEO_18) |
| 19 | `19_clone_dos_profile.py --source <profile> --names-file hosts.txt` | Clone a DoS profile once per hostname (verified before loading) | [Watch](VIDEO_19) |
| 21 | `21_url_header_rule.py --policy <p> --prefix /api/v1/app/` | Add a header-based content profile rule to many WAF URLs at once | [Watch](VIDEO_21) |

## Examples

```bash
python 13_pre_change_snapshot.py --name before_asu_update     # before any change
python 02_blocking_readiness.py --max 1000                     # which policies can go to blocking
python 17_waf_mode_change.py --mode blocking --policies Shop-WAF-Policy            # dry run
python 17_waf_mode_change.py --mode blocking --policies Shop-WAF-Policy --apply
python 16_pool_member_toggle.py 10.10.30.21 disable --apply --save                  # patch a server
python 14_ha_diff.py --peer 10.10.10.12                        # after a change, check the peer
python 18_ip_list_add.py datagroup dg_blocklist --ips 198.51.100.23 --apply
```

## Google Chat alerts

`gchat_send.py` runs any script and posts its output to a Google Chat webhook
(Space > Apps & integrations > Webhooks > Add webhook).

```bash
export GCHAT_WEBHOOK='https://chat.googleapis.com/v1/spaces/...'
python gchat_send.py --test
python gchat_send.py --title "ltm-01 health" --issues-only -- python 15_daily_health.py
```

`--issues-only` posts only when the script exits non-zero. Scripts 07, 08, 14 and 15 exit with
code 2 when they find a problem. Check the F5 can reach Google first:
`curl -sI https://chat.googleapis.com | head -1`.

## Scheduled reports

```bash
cd /shared/f5-automation-scripts
cp f5tools.env.example f5tools.env && chmod 600 f5tools.env
vi f5tools.env          # read-only user, password, webhook, peer IP
./run_daily.sh          # run once by hand, check the Chat space
./install_cron.sh       # adds three cron lines and keeps the F5's own system jobs
```

| Job | When | What is posted |
|---|---|---|
| `run_daily.sh` | 07:00 daily | Health and pools down (only if there is a problem), WAF top 10 requests, DoS last 24h |
| `run_weekly.sh` | Monday 08:00 | Certs expiring in 30 days, HA drift (only if any), blocking readiness, profile gaps |
| `run_monthly.sh` | 1st, 08:30 | Unused objects, signature status, WAF policy summary |

The last run is logged in `/shared/f5tools_out/run_daily_last.txt` (same for weekly and monthly).
To stop, run `crontab -e` and delete the three `run_*.sh` lines. **Never run `crontab -r` on an F5**:
it deletes the system jobs too.

## Safety notes

- Use a **read-only account** for reports and cron jobs.
- Keep `f5tools.env` at `chmod 600`. It is in `.gitignore`; never commit it.
- Run change scripts on the **active** unit, then sync to the peer.
- CSV files, UCS files and qkviews contain your config and IPs. Don't upload them anywhere public.
- Scripts 02, 03 and 04 read the WAF request log over REST in small pages, because large
  requests can time out. If the F5 is slow, lower `--page`.
- Field names can differ between TMOS versions. If a column comes out empty, run with `--raw`
  and adjust `SELECT` in `asm_events.py`.

## Requirements

- BIG-IP with iControl REST enabled (developed and used on 17.1; should work on 13.1 and later)
- An account with at least read access (Administrator or Resource Admin for the change scripts)
- Advanced WAF / ASM provisioned for the WAF and DoS scripts

## License

MIT. See [LICENSE](LICENSE).
