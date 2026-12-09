# 🛡️ Cloud SSH/Telnet Honeypot & SOC Command Center

An end-to-end threat intelligence, deception engineering, and SOC analytics platform built around a hardened **Cowrie SSH/Telnet honeypot** on **AWS EC2** (`fin-api-gw01`). It pulls rotated logs over compressed SSH, enriches attacker IPs with 100% keyless threat intelligence, classifies bots vs. human intruders, fires real-time Telegram trap-file alerts, and visualizes telemetry in an interactive **Streamlit + Folium + Plotly** dashboard.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[Internet Attackers<br/>Ports 22 / 23] --> B[AWS EC2 Ubuntu<br/>iptables 22→2222, 23→2223]
    B --> C[Cowrie Honeypot<br/>Isolated Non-Root User<br/>Decoy fin-api-gw01]
    C -->|Gzip SSH Log Sync<br/>sync_logs.py| D[Python ETL<br/>Batch GeoIP + Shodan InternetDB +<br/>FireHOL / Feodo + Bot/Human Classifier]
    D --> E[Streamlit / Folium / Plotly<br/>SOC Command Center]
    D -->|Trap File Breach| F[Telegram<br/>Real-Time Alerts]
    G[Windows Task Scheduler<br/>Every 6 Hours] --> D
```

---

## ✨ Key Features

- **Hardened Cloud Deployment:** Admin SSH isolated to a non-standard port (`52222`) with key-only authentication; Cowrie runs under an isolated non-root `cowrie` user with `iptables` port redirection (`22 → 2222`, `23 → 2223`).
- **Deception Engineering (`setup_realistic_honeyfs.sh`):** Configures `fin-api-gw01`, scrubs telltale placeholder files, populates realistic user dotfiles (`.bashrc`, `.profile`, `.bash_history`), and plants a breadcrumb script (`/opt/deploy/sync_backups.sh`) leading to 3 locked decoy files:
  - `/var/backups/q4_finance_export.enc` (OpenSSL AES-256-CBC)
  - `/opt/deploy/aws_root_backup.b64` (Base64-encoded note)
  - `/home/deploy/.secrets/db_prod_dump.zip` (Password-protected ZIP)
- **Automated & Atomic Log Sync (`sync_logs.py`):** Pulls all rotated `cowrie.json*` logs via `gzip -c` over SSH with `BatchMode=yes`, atomically replaces local `cowrie.json`, and deduplicates events across syncs. Supports both one-click UI sync and silent 6-hour background sync via Windows Task Scheduler (`setup_auto_sync.ps1`).
- **100% Keyless Threat Intelligence (`parse_logs.py`):**
  - **Batch GeoIP:** `http://ip-api.com/batch` (up to 100 IPs per request, cached in `geoip_cache.json`).
  - **Shodan InternetDB:** Attacker open ports, server tags, hostnames, and known CVEs (7-day cache in `intel_cache.json`).
  - **Local CIDR Blocklist Matching:** Cross-checks IPs against cached **FireHOL Level 1** and **Feodo Tracker** feeds (`threat_feeds/`, 24-hour refresh).
- **Automated Bot vs. Human Classifier:** Analyzes per-session median inter-command gaps and command signatures to label sessions as `🤖 Automated Bot`, `🧑‍💻 Likely Human`, or `🔍 Scanner/Recon`.
- **Attack Indicator & Malware Tracking:** Extracts downloaded payloads (SHA-256) and command-referenced URLs/IPs (filtering DNS/loopback noise), exporting `iocs.csv` and `payloads.csv` with VirusTotal pivot links.
- **Real-Time Telegram Trap-File Alerts:** Sends deduplicated HTML alerts (`alerted_sessions.json`) with attacker location, ISP, malicious-IP status, Shodan tags, executed command, and AbuseIPDB/Shodan links whenever a decoy file is accessed.
- **Executive Dark-Mode SOC Dashboard (`app.py`):**
  - **8 KPI Cards (4+4 Grid)** & **Interactive Folium Attack Map** (OpenStreetMap / Esri Satellite) with origin-to-target trajectory lines.
  - **3-Tab Plotly Analytics:** Attack Trends & Actor Breakdown, Top Attackers (IPs & Countries), and MITRE ATT&CK Tactics & Credentials.
  - **Individual Attacker Inspector** with 1-click AbuseIPDB, VirusTotal, and Shodan pivot buttons.
  - **Multi-Format Forensic Incident Reports:** Export per-IP reports as **PDF** (`.pdf`), **Word** (`.docx`), or **Notepad** (`.txt`).

---

## 📁 Project Structure

```text
├── app.py                        # Streamlit SOC dashboard & PDF/DOCX/TXT report generator
├── parse_logs.py                 # Log deduplication, GeoIP, Shodan, blocklists, IOCs & Telegram alerts
├── sync_logs.py                  # Gzip SSH log sync + parser runner + last_synced.txt updater
├── setup_auto_sync.ps1           # Registers 6-hour Windows Scheduled Task (HoneypotAutoSync)
├── setup_realistic_honeyfs.sh    # AWS Cowrie honeyfs hardening & locked decoy deployment script
├── config.example.json           # Template for AWS SSH & Telegram credentials
├── requirements.txt              # Python dependencies
└── .gitignore                    # Excludes secrets, keys, raw logs, caches, and CSV exports
```

---

## 🚀 Local Setup

1. **Clone the repository and create a virtual environment:**
   ```powershell
   git clone https://github.com/balu-0555/cloud-honeypot-soc.git
   cd cloud-honeypot-soc
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Configure AWS & Telegram credentials:**
   - Copy `config.example.json` to `config.json`.
   - Fill in `aws_ip`, `aws_port`, `pem_filename` (stored in `~/Downloads`), and optional `telegram_bot_token` / `telegram_chat_id`.

3. **Deploy deception files to AWS EC2 (optional, one-time):**
   ```powershell
   scp -i $HOME\Downloads\<your-key.pem> -P <AWS_PORT> .\setup_realistic_honeyfs.sh ubuntu@<AWS_IP>:/tmp/setup_realistic_honeyfs.sh
   ssh -i $HOME\Downloads\<your-key.pem> -p <AWS_PORT> ubuntu@<AWS_IP> "sudo mv /tmp/setup_realistic_honeyfs.sh /home/cowrie/my-honeypot/ && sudo chown cowrie:cowrie /home/cowrie/my-honeypot/setup_realistic_honeyfs.sh && sudo -u cowrie bash -c 'cd ~/my-honeypot && chmod +x setup_realistic_honeyfs.sh && ./setup_realistic_honeyfs.sh'"
   ```

4. **Launch the SOC Dashboard:**
   ```powershell
   streamlit run app.py
   ```
   Click **🔄 Sync Latest Logs from AWS** in the sidebar to pull logs and run threat enrichment.

5. **Enable 6-hour automatic background sync (Windows):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup_auto_sync.ps1
   ```

---

## 🛠️ Tech Stack

- **Cloud & Networking:** AWS EC2, Security Groups, Linux `iptables`, OpenSSH hardening
- **Deception:** Cowrie Honeypot (`honeyfs` & `fs.pickle`)
- **ETL & Threat Intel:** Python, Pandas, `ip-api.com` Batch GeoIP, Shodan InternetDB, FireHOL Level 1, Feodo Tracker
- **Alerting & Reporting:** Telegram Bot API, `fpdf2`, `python-docx`
- **Visualization:** Streamlit, Folium (`streamlit-folium`), Plotly

---

## ⚠️ Limitations & Engineering Trade-offs

- **Keyword-Based MITRE Mapping:** Rule-based string matching is transparent and fast, but can miss heavily obfuscated or encoded payloads and may produce edge-case false positives.
- **Telnet Fingerprinting Trade-off (Red-Team Self-Audit):** Nmap `-sV` fingerprints Port 23 as `Cowrie Honeypot telnetd` while Port 22 passes as clean `OpenSSH 9.2p1 Debian`. Port 23 is intentionally kept open during botnet collection because automated Mirai/Katana scanners do not run service fingerprinting, whereas an internal corporate deception deployment would disable Telnet.
- **Auth Tightening (Red-Team Self-Audit):** Tightened `etc/userdb.txt` after discovering Cowrie's default wildcard auth created empty `/home/<user>` directories with numeric UIDs (`7172`), a giveaway to human attackers.
- **Future Roadmap:** Real-time log streaming via Filebeat or Wazuh agent into an ELK/Wazuh SIEM, automated sandbox detonation for captured ELF binaries, and Docker Compose packaging.
