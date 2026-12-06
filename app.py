import streamlit as st
import pandas as pd
import folium
from streamlit_folium import st_folium
import subprocess
import sys
import os
import json

st.set_page_config(page_title="SOC Honeypot Command Center", layout="wide")

CSV_FILE = "enriched_attacks.csv"

# Load sensitive connection details from local config.json (ignored by Git)
CONFIG = {}
if os.path.exists("config.json"):
    with open("config.json", "r", encoding="utf-8") as f:
        CONFIG = json.load(f)

AWS_IP = CONFIG.get("aws_ip", "YOUR_EC2_PUBLIC_IP")
AWS_PORT = str(CONFIG.get("aws_port", "22"))
PEM_PATH = os.path.join(os.path.expanduser("~"), "Downloads", CONFIG.get("pem_filename", "aws-honeypot.pem"))

# EC2 instance is in ap-southeast-2 (Sydney)
HONEYPOT_COORDS = [-33.8688, 151.2093]

HONEYFILE_KEYWORDS = [".env", "backup.sh", "db_backup", "id_rsa_prod", ".bash_history", "prod-api.conf"]

# --- Sidebar: Controls & Sync ---
with st.sidebar:
    st.header("⚙️ SOC Controls")
    if st.button("🔄 Sync Latest Logs from AWS", use_container_width=True, type="primary"):
        with st.spinner("Pulling cowrie.json from AWS & enriching IPs..."):
            try:
                scp_cmd = [
                    "scp", "-i", PEM_PATH, "-P", AWS_PORT,
                    f"ubuntu@{AWS_IP}:/home/cowrie/my-honeypot/var/log/cowrie/cowrie.json", "."
                ]
                subprocess.run(scp_cmd, check=True, capture_output=True, text=True)
                subprocess.run([sys.executable, "parse_logs.py"], check=True, capture_output=True, text=True)
                st.success("Synced & updated!")
                st.rerun()
            except Exception as e:
                st.error(f"Sync failed: {e}")

    st.divider()
    map_style = st.selectbox("🗺️ Map Style", ["OpenStreetMap", "Esri Satellite"])

st.title("🛡️ Cloud SSH/Telnet Honeypot — SOC Command Center")
st.caption(f"Live telemetry from AWS EC2 `prod-web-01` ({AWS_IP} • Sydney `ap-southeast-2`)")

if not os.path.exists(CSV_FILE):
    st.error("`enriched_attacks.csv` not found. Click **Sync Latest Logs from AWS** in the sidebar.")
    st.stop()

df = pd.read_csv(CSV_FILE).fillna("")
if df.empty:
    st.warning("No attack events found yet.")
    st.stop()

# Parse timestamps for timeline
df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce")

# Sidebar Country Filter
with st.sidebar:
    countries = sorted(df["country"].unique().tolist())
    selected_countries = st.multiselect("🌍 Filter by Country", countries, default=countries)

filtered_df = df[df["country"].isin(selected_countries)]

if filtered_df.empty:
    st.warning("No events match the selected country filter.")
    st.stop()

# --- Honeyfile Breach Detection ---
decoy_hits = filtered_df[
    filtered_df["command"].str.contains("|".join(HONEYFILE_KEYWORDS), case=False, na=False)
]
if not decoy_hits.empty:
    st.error(
        f"🚨 **HONEYFILE BREACH DETECTED:** {len(decoy_hits)} command(s) accessed decoy production files "
        f"(`.env`, backups, or `.bash_history`) from {decoy_hits['src_ip'].nunique()} unique IP(s)!"
    )

# --- Top KPI Metrics ---
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Attack Events", len(filtered_df))
col2.metric("Unique Attacker IPs", filtered_df["src_ip"].nunique())
col3.metric("Countries Detected", filtered_df[filtered_df["country"] != "Unknown"]["country"].nunique())
col4.metric("Commands Captured", len(filtered_df[filtered_df["event_type"] == "cowrie.command.input"]))
col5.metric("Decoy File Hits", len(decoy_hits))

st.divider()

# --- Interactive World Attack Map ---
st.subheader("🌍 Global Attacker Origins & Trajectories")

tile_url = "OpenStreetMap"
tile_attr = None
if map_style == "Esri Satellite":
    tile_url = "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}"
    tile_attr = "Tiles © Esri"

m = folium.Map(location=[10, 40], zoom_start=2, tiles=tile_url, attr=tile_attr)

# Plot Honeypot Target Marker
folium.Marker(
    location=HONEYPOT_COORDS,
    popup="<b>Target Honeypot:</b> prod-web-01<br><b>Region:</b> AWS Sydney (ap-southeast-2)",
    icon=folium.Icon(color="blue", icon="shield", prefix="fa")
).add_to(m)

map_df = filtered_df[(filtered_df["lat"] != 0.0) & (filtered_df["lon"] != 0.0)]
if not map_df.empty:
    ip_counts = map_df.groupby(["src_ip", "country", "city", "isp", "lat", "lon"]).size().reset_index(name="attacks")
    for _, row in ip_counts.iterrows():
        radius = min(6 + (row["attacks"] * 1.2), 22)
        popup_html = (
            f"<b>Attacker IP:</b> {row['src_ip']}<br>"
            f"<b>Location:</b> {row['city']}, {row['country']}<br>"
            f"<b>ISP:</b> {row['isp']}<br>"
            f"<b>Events:</b> {row['attacks']}"
        )
        # Attacker node
        folium.CircleMarker(
            location=[row["lat"], row["lon"]],
            radius=radius,
            color="#ff4b4b",
            fill=True,
            fill_color="#ff4b4b",
            fill_opacity=0.7,
            popup=folium.Popup(popup_html, max_width=250)
        ).add_to(m)
        # Trajectory line to Honeypot
        folium.PolyLine(
            locations=[[row["lat"], row["lon"]], HONEYPOT_COORDS],
            color="#ff4b4b",
            weight=1.5,
            opacity=0.45,
            dash_array="5"
        ).add_to(m)

st_folium(m, width=None, height=460, returned_objects=[])

st.divider()

# --- Analytics Row ---
left, right = st.columns(2)

with left:
    st.subheader("📈 Attack Volume Over Time")
    timeline = filtered_df.dropna(subset=["dt"]).set_index("dt").resample("h").size()
    if not timeline.empty:
        st.line_chart(timeline)
    else:
        st.info("Not enough timestamp data yet.")

with right:
    st.subheader("🚩 Top Attacking Countries")
    st.bar_chart(filtered_df["country"].value_counts().head(10))

st.divider()

# --- Global Top Credentials & Recent Commands Row ---
c1, c2 = st.columns(2)

with c1:
    st.subheader("🔑 Top Attempted Credentials (All Attackers)")
    creds = filtered_df[(filtered_df["username"] != "") | (filtered_df["password"] != "")]
    if not creds.empty:
        cred_table = (
            creds.groupby(["username", "password"])
            .size()
            .reset_index(name="Attempts")
            .sort_values(by="Attempts", ascending=False)
            .head(15)
        )
        st.dataframe(cred_table, use_container_width=True, hide_index=True)
    else:
        st.info("No password login attempts recorded yet.")

with c2:
    st.subheader("💻 Recent Captured Commands (All Attackers)")
    cmds = filtered_df[filtered_df["event_type"] == "cowrie.command.input"][["timestamp", "src_ip", "country", "command"]]
    if not cmds.empty:
        st.dataframe(cmds.tail(25), use_container_width=True, hide_index=True)
    else:
        st.info("No shell commands captured yet.")

st.divider()

# --- Individual Attacker & Session Inspector ---
st.subheader("🕵️ Individual Attacker & Session Inspector")

ip_list = filtered_df["src_ip"].unique().tolist()
selected_ip = st.selectbox("Select an Attacker IP to isolate their activity:", ip_list)

ip_df = filtered_df[filtered_df["src_ip"] == selected_ip]
first_seen = ip_df["timestamp"].min()
last_seen = ip_df["timestamp"].max()
country = ip_df["country"].iloc[0]
city = ip_df["city"].iloc[0]
isp = ip_df["isp"].iloc[0]

p1, p2, p3 = st.columns(3)
p1.metric("Location", f"{city}, {country}")
p2.metric("ISP", isp[:28] + ("..." if len(isp) > 28 else ""))
p3.metric("Sessions", ip_df["session"].nunique() if "session" in ip_df.columns else 1)

if "session" in ip_df.columns:
    sessions = ["All Sessions"] + ip_df["session"].unique().tolist()
    selected_session = st.selectbox("Filter by Session ID:", sessions)
    view_df = ip_df if selected_session == "All Sessions" else ip_df[ip_df["session"] == selected_session]
else:
    view_df = ip_df

tab1, tab2 = st.tabs(["💻 Isolated Commands", "🔑 Credentials Tried"])

with tab1:
    cmd_cols = ["timestamp", "session", "command"] if "session" in view_df.columns else ["timestamp", "command"]
    ip_cmds = view_df[view_df["event_type"] == "cowrie.command.input"][cmd_cols]
    if not ip_cmds.empty:
        st.dataframe(ip_cmds, use_container_width=True, hide_index=True)
    else:
        st.info("This IP did not execute any shell commands (brute-force only).")

with tab2:
    creds_tried = view_df[(view_df["username"] != "") | (view_df["password"] != "")][["timestamp", "username", "password", "event_type"]]
    if not creds_tried.empty:
        st.dataframe(creds_tried, use_container_width=True, hide_index=True)
    else:
        st.info("No credentials recorded for this session.")

# --- Forensic Report Download ---
cmds_run = ip_df[ip_df["command"] != ""]["command"].tolist()
cmds_joined = " ".join(cmds_run)
creds_unique = ip_df[(ip_df["username"] != "") | (ip_df["password"] != "")][["username", "password"]].drop_duplicates()
touched_decoy = any(k in cmds_joined.lower() for k in HONEYFILE_KEYWORDS)

mitre_tags = []
if not creds_unique.empty:
    mitre_tags.append("- **T1110.001** — Brute Force: Password Guessing")
if any(c in cmds_joined for c in ["uname", "lscpu", "cpuinfo"]):
    mitre_tags.append("- **T1082** — System Information Discovery")
if any(c in cmds_joined for c in ["whoami", "/etc/passwd", "id"]):
    mitre_tags.append("- **T1087.001** — Account Discovery")
if any(c in cmds_joined for c in ["wget", "curl", "tftp", "ftpget"]):
    mitre_tags.append("- **T1105** — Ingress Tool Transfer")
if any(c in cmds_joined for c in ["iptables", "ufw"]):
    mitre_tags.append("- **T1562.004** — Impair Defenses: Disable or Modify System Firewall")
if touched_decoy:
    mitre_tags.append("- **T1552.001** — Unsecured Credentials: Credentials In Files (Decoy Accessed)")
if cmds_run:
    mitre_tags.append("- **T1059.004** — Command and Scripting Interpreter: Unix Shell")

fence = "`" * 3
report_text = f"""# Honeypot Forensic Incident Report: {selected_ip}

## 1. Attacker Profile
- **Source IP:** `{selected_ip}`
- **Location:** {city}, {country}
- **ISP:** {isp}
- **First Seen:** {first_seen}
- **Last Seen:** {last_seen}
- **Total Events:** {len(ip_df)}
- **Decoy Honeyfile Accessed:** {"YES (HIGH PRIORITY)" if touched_decoy else "No"}

## 2. Mapped MITRE ATT&CK Techniques
{chr(10).join(mitre_tags) if mitre_tags else "- None mapped"}

## 3. Attempted Credentials
{creds_unique.to_string(index=False) if not creds_unique.empty else "None recorded"}

## 4. Executed Shell Commands
{fence}bash
{chr(10).join(cmds_run) if cmds_run else "# No commands executed"}
{fence}
"""

st.download_button(
    label=f"⬇️ Download Forensic Report for {selected_ip} (.md)",
    data=report_text,
    file_name=f"incident_report_{selected_ip.replace('.', '_')}.md",
    mime="text/markdown"
)