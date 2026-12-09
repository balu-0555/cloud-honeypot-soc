# 🛡️ Cloud SSH/Telnet Honeypot & SOC Command Center — Complete A-to-Z Project Report

**Target Sensor Identity:** `fin-api-gw01` (AWS EC2 `ap-southeast-2` / Sydney)  
**Repository:** `https://github.com/balu-0555/cloud-honeypot-soc`  
**Report Generated:** 2026-12-09  

---

## 1. Executive Summary

This project is an end-to-end **Cloud Deception Engineering, Threat Intelligence, and SOC Analytics Platform**. It deploys a hardened **Cowrie SSH/Telnet honeypot** on AWS EC2 to capture real-world brute-force attempts, botnet payload droppers, and interactive human intrusions, then processes and enriches those logs locally using **100% keyless threat intelligence** and visualizes them in a dark-mode **Streamlit + Folium + Plotly** command center with **Telegram real-time alerting and compressed log backups**.

---

## 2. System Architecture (End-to-End Flow)

```mermaid
flowchart LR
    A[Internet Attackers<br/>Ports 22 / 23] --> B[AWS EC2 Ubuntu<br/>iptables 22→2222, 23→2223<br/>Admin SSH on 52222]
    B --> C[Cowrie Honeypot<br/>Isolated user: cowrie<br/>Decoy host: fin-api-gw01]
    C -->|Gzip SSH Sync<br/>sync_logs.py| D[Python ETL Pipeline<br/>parse_logs.py]
    D --> E[100% Keyless Threat Intel<br/>Batch GeoIP + Shodan InternetDB +<br/>FireHOL L1 + Feodo Tracker]
    D --> F[Bot vs. Human Classifier<br/>+ Indicator/Payload Extractor]
    D --> G[Streamlit / Folium / Plotly<br/>SOC Dashboard & PDF/DOCX/TXT Reports]
    D -->|Trap File Breach| H[Telegram Real-Time Alerts]
    C -->|Daily .json.gz Backup| H
    I[Windows Task Scheduler<br/>HoneypotAutoSync every 6h] --> D
```

---

## 3. Complete File & Component Inventory

| File | Purpose | Tracked in Git |
| :--- | :--- | :---: |
| `app.py` | Streamlit SOC Command Center: 4+4 KPI grid, Folium global attack map, 3-tab Plotly analytics, malware/link table, time-sorted Attacker Inspector, 1-click pivots, PDF/DOCX/TXT forensic reports | Yes |
| `parse_logs.py` | ETL engine: log deduplication, `ip-api.com/batch` GeoIP, Shodan InternetDB, FireHOL/Feodo CIDR matching, Bot vs. Human classifier, IOC/payload extraction, Telegram trap-file alerts | Yes |
| `sync_logs.py` | Unified sync runner: gzip-compressed SSH pull of all `cowrie.json*` rotated logs, atomic `.tmp` replacement, parser execution, `last_synced.txt` update, and daily `.json.gz` Telegram backup | Yes |
| `setup_auto_sync.ps1` | Registers the `HoneypotAutoSync` Windows Scheduled Task to run `sync_logs.py` silently every 6 hours via `venv\Scripts\pythonw.exe` | Yes |
| `setup_realistic_honeyfs.sh` | Idempotent AWS Cowrie deployment script: sets identity to `fin-api-gw01`, scrubs honeypot tells, adds dotfiles, plants 3 locked decoy files + breadcrumb trail, rebuilds `fs.pickle`, restarts Cowrie | Yes |
| `aws_tg_watch.py` | 24/7 AWS EC2-side stdlib watcher: checks `cowrie.json*` every 6h via `cron` (`0 */6 * * *`), sends Telegram trap-file alerts and daily `.json.gz` backups even when laptop is off | Yes |
| `config.example.json` | Safe template for `aws_ip`, `aws_port`, `pem_filename`, `telegram_bot_token`, `telegram_chat_id` | Yes |
| `requirements.txt` | Pinned/required Python dependencies (`streamlit`, `pandas`, `folium`, `streamlit-folium`, `requests`, `plotly`, `fpdf2`, `python-docx`) | Yes |
| `.gitignore` | Excludes secrets, `.pem` keys, `cowrie.json`, CSV exports, JSON caches, `threat_feeds/`, `last_synced.txt`, `last_tg_backup.txt`, `venv/` | Yes |
| `README.md` | Public project documentation, setup instructions, tech stack, and engineering trade-offs | Yes |
| `PROJECT_REPORT.md` | This comprehensive A-to-Z technical report, telemetry log, and operational runbook | Yes |
| `config.json` | Local runtime secrets (AWS IP/port/key + Telegram bot token/chat ID) | **No** |
| `cowrie.json` | Concatenated local copy of all rotated Cowrie JSON logs | **No** |
| `enriched_attacks.csv` | Enriched per-event dataset consumed by `app.py` | **No** |
| `iocs.csv` | Deduplicated Attack Indicators (`attacker_ip`, `c2_url`, `payload_sha256`) with VirusTotal pivot URLs | **No** |
| `payloads.csv` | Deduplicated downloaded malware & command-referenced attack links | **No** |
| `geoip_cache.json` / `intel_cache.json` | Local caches for GeoIP and Shodan InternetDB (7-day TTL) | **No** |
| `threat_feeds/` | Cached FireHOL Level 1 and Feodo Tracker blocklists (24-hour TTL) | **No** |
| `alerted_sessions.json` | Tracks already-alerted trap-file commands so repeated syncs never send duplicate Telegram alerts | **No** |

---

## 4. Chronological Development & Upgrade Log (Everything Built So Far)

1. **Historical Log Rotation Sync Fix:** Replaced single-file `scp` with `ssh` + `cat /home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*`, later upgraded to `gzip -c` over SSH (`~10x` smaller transfer) with `-o BatchMode=yes -o ConnectTimeout=15` and atomic `.tmp` + `os.replace()` so failed syncs never wipe local `cowrie.json`.
2. **Event Deduplication:** Added line-level and composite-key `(timestamp, session, eventid, input/message, username, password, url)` deduplication in `parse_logs.py`.
3. **100% Keyless Threat Intelligence:**
   - **Batch GeoIP:** Upgraded from `1.4s`-per-IP sequential calls to `POST http://ip-api.com/batch` (up to 100 IPs per request).
   - **Shodan InternetDB:** Keyless `GET https://internetdb.shodan.io/{ip}` with `requests.Session()` pooling and 7-day `intel_cache.json` TTL.
   - **Public Blocklists:** Local IP/CIDR matching via Python's `ipaddress` module against **FireHOL Level 1** and **Feodo Tracker** (`24h` cache in `threat_feeds/`).
4. **Attack Indicator & Payload Tracking:** Extracted `cowrie.session.file_download` hashes/URLs and regex-matched URLs/IPs from `cowrie.command.input`. Fixed VirusTotal 404s (`gui/search/{shasum}`, `gui/ip-address/{host}`, `gui/url/{url_sha256}`), filtered DNS/loopback noise (`1.1.1.1`, `8.8.8.8`, `8.8.4.4`, `127.0.0.1`, `0.0.0.0`), and deduplicated `payloads.csv` by `(session, url)` preferring rows with `shasum`.
5. **Bot vs. Human Classifier:** Added `classify_sessions()` using median inter-command gaps and command signatures (`🤖 Automated Bot`, `🧑‍💻 Likely Human`, `🔍 Scanner/Recon`) plus `session_duration_sec`.
6. **Real-Time Telegram Alerts & Daily Log Backups:**
   - HTML-escaped Telegram alerts (`sendMessage`) on any `HONEYFILE_KEYWORDS` command hit, deduplicated via `alerted_sessions.json`.
   - Daily gzip-compressed `cowrie_backup_YYYY-MM-DD.json.gz` upload (`sendDocument`) + manual **📦 Backup Logs to Telegram** sidebar button so zero historical data is ever lost.
7. **Executive Dark-Mode Dashboard & Multi-Format Reports:**
   - Redesigned analytics into 3 clean Plotly tabs wrapped in bordered dark cards.
   - Replaced `.md`-only export with **PDF (`.pdf`)**, **Word (`.docx`)**, and **Notepad (`.txt`)** forensic reports (fixing `fpdf2` horizontal wrap edge cases with explicit widths and `wrapmode="CHAR"`).
   - Added plain-English UI labels, `Time Window` filter, `re.escape()` fix on trap-file regex matching, and time-sorted attacker views (`Most Recent`, `Oldest First`, `Most Active`).
8. **Deception Engineering (`setup_realistic_honeyfs.sh`):** Created an idempotent AWS deployment script renaming the decoy host to `fin-api-gw01`, scrubbing telltale files, adding `.bashrc`/`.profile`, and planting a realistic sysadmin breadcrumb trail to 3 locked decoy files.

---

## 5. Observed Telemetry & Attack Findings (Current Dataset)

*Capture Window:* `2026-12-06T05:48:15Z` → `2026-12-09T04:39:47Z` (~3 days)

| Metric | Observed Value |
| :--- | :--- |
| **Total Unique Events** | `13,769` |
| **Unique Attacker IPs** | `101` across `34` countries |
| **Known Malicious IPs (Blocklist Hits)** | `3` |
| **Total Sessions Classified** | `429` (`385` Automated Bot, `33` Scanner/Recon, `11` Likely Human) |
| **Commands Captured (`cowrie.command.input`)** | `12,922` |
| **Successful Logins (`cowrie.login.success`)** | `397` (`53` failed logins) |
| **File Download Events (`cowrie.session.file_download`)** | `397` |
| **Extracted Attack Indicators (`iocs.csv`)** | `198` |
| **Deduplicated Payload Entries (`payloads.csv`)** | `74` |

- **Top 5 Attacking Countries (by event volume):** United States (`3,521`), Morocco (`1,525`), United Kingdom (`1,510`), South Korea (`975`), Brazil (`820`).
- **Top 5 Attempted Usernames:** `admin` (`319`), `root` (`75`), `test` (`6`), `ubuntu` (`5`), `GET / HTTP/1.0` (`3`).
- **Top 5 Attempted Passwords:** `admin` (`312`), `ubuntu` (`3`), `admin12` (`3`), `admin123` (`3`), `Via: SIP/2.0/TCP nm;branch=foo` (`3`).

---

## 6. Honest Engineering Review: What Makes This Honeypot Good vs. Bad

### ✅ Strengths (What Makes It Good)
1. **Zero-Cost, Keyless Threat Intel:** Combines `ip-api.com/batch`, Shodan InternetDB, FireHOL Level 1, and Feodo Tracker with local caching—no paid API keys or rate-limit lockouts.
2. **Strong Host-Level Isolation:** Admin SSH is moved to a non-standard key-only port (`52222`), while Cowrie runs as an unprivileged `cowrie` user behind `iptables` port redirection.
3. **Behavioral Differentiation:** Separating `🤖 Automated Bot` mass-droppers from `🧑‍💻 Likely Human` interactive sessions lets an analyst immediately focus on the ~2–3% of sessions where a real person is typing commands.
4. **Realistic Deception Chaining:** Instead of obvious `passwords.txt` traps, `setup_realistic_honeyfs.sh` uses `.bash_history` → `/opt/deploy/sync_backups.sh` → encrypted/zipped/base64 decoy archives, mimicking real enterprise misconfigurations.
5. **Resilient Sync & Off-Site Backups:** Atomic file replacement prevents log corruption, and daily `.json.gz` Telegram backups (~493 KB for ~9.5 MB raw) preserve full history off-box.
6. **Executive-Ready Reporting:** One-click PDF, Word, and Notepad incident reports with MITRE ATT&CK mappings and VirusTotal/AbuseIPDB/Shodan pivots.

### ⚠️ Weaknesses & Limitations (What Makes It Bad / Trade-offs)
1. **Pull-Based Sync vs. Real-Time Streaming:** Currently, `sync_logs.py` runs on your Windows laptop (manually or every 6 hours via Task Scheduler). If your laptop is asleep or powered off, **Telegram trap-file alerts are delayed** until the next sync. *(See Section 7 for the 24/7 AWS fix.)*
2. **Telnet Service Fingerprinting (`Port 23`):** Nmap `-sV` fingerprints Port 23 as `Cowrie Honeypot telnetd` (whereas Port 22 passes as `OpenSSH 9.2p1 Debian`). Kept open intentionally to catch Mirai/Katana IoT botnets, which do not run `-sV`.
3. **Rule-Based MITRE Mapping:** Keyword matching (`wget`, `uname`, `iptables`) is fast and transparent, but misses heavily obfuscated/base64-wrapped shell payloads.
4. **Static Binary Capture Only:** Cowrie logs downloaded payload hashes (`shasum`) and URLs, but does not detonate captured ELF binaries in a sandbox.
5. **Local CSV Storage:** CSV files work great up to ~100k–250k events, but multi-month high-volume deployments would eventually benefit from SQLite, PostgreSQL, or an ELK/Wazuh SIEM.

---

## 7. Running 24/7 Long-Term (Telegram Alerts Without Opening Your Laptop)

Right now, `HoneypotAutoSync` runs on your **Windows PC**, which only executes when your PC is turned on. To get **instant 24/7 Telegram alerts and daily log backups even when your laptop is closed**, run a lightweight watcher **directly on the AWS EC2 server**:

### Option A: Lightweight Cron Alert + Backup Script on AWS EC2 (Recommended, $0 extra cost)
1. Create a small Python script `/home/cowrie/tg_watch.py` on EC2 that reads `cowrie.json` every **5 minutes** via `cron`, checks for `HONEYFILE_KEYWORDS` in `cowrie.command.input`, tracks sent alerts in `/home/cowrie/alerted.json`, and posts directly to Telegram.
2. Add a daily `cron` job at `23:55 UTC` to gzip `/home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*` and upload to Telegram via `sendDocument`:
   ```bash
   # On EC2 as user `cowrie` (crontab -e):
   */5 * * * * /usr/bin/python3 /home/cowrie/tg_watch.py >/dev/null 2>&1
   55 23 * * * gzip -c /home/cowrie/my-honeypot/var/log/cowrie/cowrie.json.$(date +\%F) > /tmp/cowrie_day.json.gz && curl -s -F chat_id="<CHAT_ID>" -F document=@/tmp/cowrie_day.json.gz "https://api.telegram.org/bot<BOT_TOKEN>/sendDocument" >/dev/null 2>&1
   ```
3. Your laptop then only needs to run `streamlit run app.py` + `sync_logs.py` whenever you want to visually explore the map, charts, and PDF reports.

---

## 8. AWS Free Credits & Billing Alerts (Before Shutting Down the Project)

Because you are running on **free AWS credits**, you should enable **AWS Budgets** and **CloudWatch Billing Alerts** so you are emailed *before* your credits run out and never get billed unexpectedly.

### Step 1: Enable Billing Alerts in AWS Console
1. Sign in to the **AWS Root Account** (or IAM user with billing access).
2. Open **Billing and Cost Management** → **Billing Preferences** (in the left sidebar).
3. Check **Receive PDF Invoice By Email** and **Receive CloudWatch Billing Alerts** → Click **Save preferences**.

### Step 2: Create an AWS Budget (Credit / Spend Threshold Alerts)
1. In **Billing and Cost Management**, go to **Budgets** → Click **Create a budget**.
2. Choose **Use a template (simplified)** → Select **Monthly cost budget** (or **Zero spend budget** if you want an alert the moment *any* non-free-tier usage appears).
3. Set your budget amount (for example, `$5.00` or `$10.00` depending on your remaining free credits).
4. Under **Email recipients**, enter your active email (`balu.a0555@gmail.com`).
5. AWS automatically notifies you at **85%** and **100%** of forecasted/actual spend (or create a **Custom Cost Budget** with alerts at **50%**, **80%**, and **95%**).

### Step 3: Check Remaining Free Credits Anytime
- Go to **Billing and Cost Management** → **Credits** in the AWS Console to see your exact remaining credit balance and expiration date.
- **Note:** An EC2 `t2.micro` / `t3.micro` instance, Elastic IP (while attached to a running instance), and 8–30 GB EBS volume consume credits/Free Tier continuously while `Running`. **Data transfer out** (from attackers or SSH syncs) is minimal (~1–5 MB/day), so your main cost driver is EC2 uptime + EBS storage.

### Step 4: Clean Shutdown Checklist (When Ready to Close the Project)
When you want to stop spending credits completely:
1. Run one final local sync & Telegram backup: `.\venv\Scripts\python.exe sync_logs.py --backup-now`.
2. Disable the Windows Scheduled Task: `Unregister-ScheduledTask -TaskName "HoneypotAutoSync" -Confirm:$false`.
3. In AWS EC2 Console (`ap-southeast-2`):
   - **Terminate** the EC2 instance (Note: *Stopping* an instance stops compute charges, but its EBS volume still incurs storage charges; *Terminating* removes both).
   - **Release** any unattached **Elastic IP** addresses (unattached Elastic IPs cost ~$0.005/hr).
   - Delete any unused **EBS Volumes** or **Snapshots**.
