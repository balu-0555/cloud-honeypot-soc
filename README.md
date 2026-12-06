# 🛡️ Cloud SSH/Telnet Honeypot & SOC Command Center

An end-to-end threat intelligence and deception engineering lab that deploys a hardened **Cowrie SSH/Telnet honeypot** on **AWS EC2**, simulates a realistic production web server (`prod-web-01`) with decoy honeyfiles, enriches attacker IPs via GeoIP, and visualizes global attacks on an interactive **Streamlit + Folium** SOC dashboard.

## 🏗️ Architecture

```mermaid
flowchart LR
    A[Internet Attackers<br/>Ports 22 / 23] --> B[AWS EC2 Ubuntu<br/>iptables 22→2222, 23→2223]
    B --> C[Cowrie Honeypot<br/>Isolated Non-Root User<br/>Decoy prod-web-01]
    C -->|Encrypted SCP Pull| D[Python ETL Pipeline<br/>parse_logs.py + GeoIP]
    D --> E[Streamlit + Folium<br/>SOC Command Center]
```

## ✨ Key Features
* **Hardened Cloud Deployment:** Admin SSH isolated to a non-standard port with key-only authentication; Cowrie runs under a restricted non-root account with `iptables` port redirection.
* **Deception Engineering (Honeyfiles):** Custom virtual filesystem (`prod-web-01`) featuring fake production `.env` credentials, Nginx reverse-proxy configs, admin `.bash_history`, and an encrypted database backup (`db_backup_2026_12.sql.enc`).
* **Real-Time Breach Alerts:** Automatically flags any attacker session that accesses decoy production files.
* **Global Attack Map:** Plots attacker origins, ISPs, and attack trajectory lines targeting the AWS EC2 region (`ap-southeast-2`).
* **Individual Attacker & Session Inspector:** Isolates commands and attempted credentials by specific attacker IP and Cowrie Session ID.
* **Automated Forensic Reporting:** Auto-maps attacker behavior to **MITRE ATT&CK** (`T1110.001`, `T1082`, `T1087.001`, `T1059.004`, `T1105`, `T1552.001`) and exports downloadable `.md` incident reports.

## 🚀 Local Setup
1. Clone the repository and create a virtual environment:
   ```bash
   git clone [https://github.com/Balu-Annapureddy/cloud-honeypot-soc.git](https://github.com/Balu-Annapureddy/cloud-honeypot-soc.git)
   cd cloud-honeypot-soc
   python -m venv venv
   ```
2. Activate the virtual environment and install dependencies:
   ```bash
   # Windows PowerShell
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Configure your AWS connection:
   * Copy `config.example.json` to `config.json`.
   * Fill in your EC2 public IP, admin SSH port, and `.pem` key filename.
4. Launch the dashboard:
   ```bash
   streamlit run app.py
   ```
   Click **Sync Latest Logs from AWS** in the sidebar to pull `cowrie.json` and enrich attacker IPs.

## 📊 Threat Intelligence Findings
*Currently collecting live multi-day telemetry. Real-world attack metrics, top credentials, and dashboard screenshots will be added after the initial capture window.*

## 🛠️ Tech Stack
* **Cloud & Networking:** AWS EC2, Security Groups, Linux `iptables`, OpenSSH hardening
* **Deception:** Cowrie Honeypot (`honeyfs` & `fsctl`)
* **ETL & Analytics:** Python, Pandas, `ip-api.com` GeoIP
* **Visualization:** Streamlit, Folium (OpenStreetMap / Esri Satellite)
