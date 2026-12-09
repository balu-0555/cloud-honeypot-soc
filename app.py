import streamlit as st
import pandas as pd
import folium
from streamlit_folium import st_folium
import plotly.express as px
from fpdf import FPDF
from docx import Document
from docx.shared import Pt
import html as html_lib
import io
import json
import os
import re
import subprocess
import sys

st.set_page_config(page_title="SOC Honeypot Command Center", layout="wide")

CSV_FILE = "enriched_attacks.csv"
IOCS_FILE = "iocs.csv"
PAYLOADS_FILE = "payloads.csv"
LAST_SYNCED_FILE = "last_synced.txt"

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

HONEYFILE_KEYWORDS = [
    ".env",
    "backup.sh",
    "sync_backups.sh",
    "db_backup",
    "id_rsa_prod",
    "prod-api.conf",
    "q4_finance_export.enc",
    "aws_root_backup.b64",
    "db_prod_dump.zip",
    ".bash_history",
]
HONEYFILE_PATTERN = "|".join(re.escape(k) for k in HONEYFILE_KEYWORDS)


def pdf_safe(text):
    """Sanitize text for FPDF core fonts (Latin-1), removing emojis cleanly."""
    s = str(text or "").replace("\u2014", "-").replace("\u2013", "-").replace("\u2022", "*")
    return s.encode("latin-1", "ignore").decode("latin-1").strip()


def style_plotly_fig(fig, horizontal_bar=False):
    """Apply consistent dark SOC theme styling to Plotly charts."""
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color="#e2e8f0"),
        margin=dict(l=10, r=20, t=40, b=20),
        xaxis=dict(gridcolor="rgba(255,255,255,0.08)"),
        yaxis=dict(
            gridcolor="rgba(255,255,255,0.08)",
            **({"autorange": "reversed"} if horizontal_bar else {}),
        ),
    )
    return fig


def build_pdf_report(ctx):
    """Generate a formatted PDF forensic incident report in memory."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Dark-navy header banner
    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(
        pdf.epw,
        14,
        pdf_safe(f"Honeypot Forensic Incident Report: {ctx['ip']}"),
        new_x="LMARGIN",
        new_y="NEXT",
        fill=True,
        align="L",
    )
    pdf.ln(4)

    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(pdf.epw, 8, "Executive Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    summary_text = (
        f"Source IP {ctx['ip']} ({ctx['city']}, {ctx['country']} | ISP: {ctx['isp']}) "
        f"generated {ctx['total_events']} event(s) between {ctx['first_seen']} and {ctx['last_seen']}. "
        f"Classification: {ctx['actor_type']}. "
        f"Trap File Accessed: {'YES (HIGH PRIORITY)' if ctx['touched_decoy'] else 'No'}."
    )
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 6, pdf_safe(summary_text), new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")
    pdf.ln(3)

    # Attacker Profile & Threat Intel Table
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(pdf.epw, 8, "1. Attacker Profile & Threat Intelligence", new_x="LMARGIN", new_y="NEXT")
    profile_rows = [
        ("Source IP", ctx["ip"]),
        ("Location", f"{ctx['city']}, {ctx['country']}"),
        ("ISP", ctx["isp"]),
        ("Actor Classification", ctx["actor_type"]),
        ("First / Last Seen", f"{ctx['first_seen']} -> {ctx['last_seen']}"),
        ("Known Malicious IP?", f"{ctx['bl_hit']} ({ctx['bl_sources']})"),
        ("Attacker's Open Ports", ctx["open_ports"] or "None"),
        ("Server Type (Shodan)", ctx["shodan_tags"] or "None"),
        ("Known CVEs", ctx["known_cves"] or "None"),
    ]
    key_w = 48
    val_w = pdf.epw - key_w
    for k, v in profile_rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(key_w, 6, pdf_safe(k), border=1)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(val_w, 6, pdf_safe(v), border=1, new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")
    pdf.ln(3)

    # Attacker Behavior (MITRE ATT&CK) Mappings Table
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(pdf.epw, 8, "2. Attacker Behavior (MITRE ATT&CK)", new_x="LMARGIN", new_y="NEXT")
    if ctx["mitre_pairs"]:
        tid_w = 35
        tdesc_w = pdf.epw - tid_w
        for tid, tdesc in ctx["mitre_pairs"]:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(tid_w, 6, pdf_safe(tid), border=1)
            pdf.set_font("Helvetica", "", 9)
            pdf.multi_cell(tdesc_w, 6, pdf_safe(tdesc), border=1, new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")
    else:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(pdf.epw, 6, "None mapped", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # Extracted Attack Indicators
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(pdf.epw, 8, "3. Attack Indicators (IPs, URLs, Hashes) & Pivot Links", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        5,
        pdf_safe(
            f"AbuseIPDB: https://www.abuseipdb.com/check/{ctx['ip']}\n"
            f"VirusTotal: https://www.virustotal.com/gui/ip-address/{ctx['ip']}\n"
            f"Shodan: https://www.shodan.io/host/{ctx['ip']}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
        wrapmode="CHAR",
    )
    if ctx["iocs_plain"]:
        for line in ctx["iocs_plain"]:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 5, pdf_safe(f"- {line}"), new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")
    else:
        pdf.set_x(pdf.l_margin)
        pdf.cell(pdf.epw, 5, "- No payload URLs or SHA-256 hashes associated with this IP.", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    # Command Timeline
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(pdf.epw, 8, "4. Executed Shell Commands", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Courier", "", 8)
    cmds_text = "\n".join(ctx["cmds_run"]) if ctx["cmds_run"] else "# No commands executed"
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 4.5, pdf_safe(cmds_text), new_x="LMARGIN", new_y="NEXT", wrapmode="CHAR")

    out = pdf.output()
    return bytes(out) if isinstance(out, (bytes, bytearray)) else out.encode("latin-1")


def build_docx_report(ctx):
    """Generate a styled Word (.docx) forensic incident report in memory."""
    doc = Document()
    doc.add_heading(f"Honeypot Forensic Incident Report: {ctx['ip']}", level=1)

    doc.add_paragraph(
        f"Source IP {ctx['ip']} ({ctx['city']}, {ctx['country']} | ISP: {ctx['isp']}) "
        f"generated {ctx['total_events']} event(s) between {ctx['first_seen']} and {ctx['last_seen']}. "
        f"Classification: {ctx['actor_type']}. "
        f"Trap File Accessed: {'YES (HIGH PRIORITY)' if ctx['touched_decoy'] else 'No'}."
    )

    doc.add_heading("1. Attacker Profile & Threat Intelligence", level=2)
    profile_rows = [
        ("Source IP", ctx["ip"]),
        ("Location", f"{ctx['city']}, {ctx['country']}"),
        ("ISP", ctx["isp"]),
        ("Actor Classification", ctx["actor_type"]),
        ("First Seen", str(ctx["first_seen"])),
        ("Last Seen", str(ctx["last_seen"])),
        ("Total Events", str(ctx["total_events"])),
        ("Known Malicious IP?", f"{ctx['bl_hit']} ({ctx['bl_sources']})"),
        ("Attacker's Open Ports", ctx["open_ports"] or "None"),
        ("Server Type (Shodan)", ctx["shodan_tags"] or "None"),
        ("Known CVEs", ctx["known_cves"] or "None"),
    ]
    tbl = doc.add_table(rows=len(profile_rows), cols=2)
    tbl.style = "Table Grid"
    for idx, (k, v) in enumerate(profile_rows):
        tbl.cell(idx, 0).text = k
        tbl.cell(idx, 1).text = str(v)

    doc.add_heading("2. Attacker Behavior (MITRE ATT&CK)", level=2)
    if ctx["mitre_pairs"]:
        mtbl = doc.add_table(rows=len(ctx["mitre_pairs"]), cols=2)
        mtbl.style = "Table Grid"
        for idx, (tid, tdesc) in enumerate(ctx["mitre_pairs"]):
            mtbl.cell(idx, 0).text = tid
            mtbl.cell(idx, 1).text = tdesc
    else:
        doc.add_paragraph("None mapped.")

    doc.add_heading("3. Attempted Credentials", level=2)
    doc.add_paragraph(ctx["creds_text"])

    doc.add_heading("4. Executed Shell Commands", level=2)
    cmd_para = doc.add_paragraph()
    cmd_run = cmd_para.add_run("\n".join(ctx["cmds_run"]) if ctx["cmds_run"] else "# No commands executed")
    cmd_run.font.name = "Courier New"
    cmd_run.font.size = Pt(9)

    doc.add_heading("5. Attack Indicators (IPs, URLs, Hashes) & Pivot Links", level=2)
    doc.add_paragraph(f"AbuseIPDB: https://www.abuseipdb.com/check/{ctx['ip']}")
    doc.add_paragraph(f"VirusTotal: https://www.virustotal.com/gui/ip-address/{ctx['ip']}")
    doc.add_paragraph(f"Shodan: https://www.shodan.io/host/{ctx['ip']}")
    if ctx["iocs_plain"]:
        for line in ctx["iocs_plain"]:
            doc.add_paragraph(line, style="List Bullet")
    else:
        doc.add_paragraph("No payload URLs or SHA-256 hashes associated with this IP.")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def build_txt_report(ctx):
    """Generate a clean ASCII plain-text forensic report for Notepad."""
    sep = "=" * 72
    sub = "-" * 72
    mitre_lines = "\n".join(f"  * {tid}: {tdesc}" for tid, tdesc in ctx["mitre_pairs"]) or "  * None mapped"
    ioc_lines = "\n".join(f"  * {line}" for line in ctx["iocs_plain"]) or "  * None associated with this IP."
    cmds_block = "\n".join(ctx["cmds_run"]) if ctx["cmds_run"] else "# No commands executed"

    return (
        f"{sep}\n"
        f"HONEYPOT FORENSIC INCIDENT REPORT: {ctx['ip']}\n"
        f"{sep}\n\n"
        f"1. ATTACKER PROFILE & THREAT INTELLIGENCE\n"
        f"{sub}\n"
        f"Source IP           : {ctx['ip']}\n"
        f"Location            : {ctx['city']}, {ctx['country']}\n"
        f"ISP                 : {ctx['isp']}\n"
        f"Actor Type          : {pdf_safe(ctx['actor_type'])}\n"
        f"First Seen          : {ctx['first_seen']}\n"
        f"Last Seen           : {ctx['last_seen']}\n"
        f"Total Events        : {ctx['total_events']}\n"
        f"Trap File Accessed   : {'YES (HIGH PRIORITY)' if ctx['touched_decoy'] else 'No'}\n"
        f"Known Malicious IP?  : {ctx['bl_hit']} (Sources: {ctx['bl_sources']})\n"
        f"Attacker's Open Ports: {ctx['open_ports'] or 'None'}\n"
        f"Server Type (Shodan) : {ctx['shodan_tags'] or 'None'}\n"
        f"Known CVEs           : {ctx['known_cves'] or 'None'}\n\n"
        f"2. ATTACKER BEHAVIOR (MITRE ATT&CK)\n"
        f"{sub}\n"
        f"{mitre_lines}\n\n"
        f"3. ATTEMPTED CREDENTIALS\n"
        f"{sub}\n"
        f"{ctx['creds_text']}\n\n"
        f"4. EXECUTED SHELL COMMANDS\n"
        f"{sub}\n"
        f"{cmds_block}\n\n"
        f"5. ATTACK INDICATORS (IPs, URLs, HASHES) & PIVOT LINKS\n"
        f"{sub}\n"
        f"  * AbuseIPDB  : https://www.abuseipdb.com/check/{ctx['ip']}\n"
        f"  * VirusTotal : https://www.virustotal.com/gui/ip-address/{ctx['ip']}\n"
        f"  * Shodan     : https://www.shodan.io/host/{ctx['ip']}\n"
        f"{ioc_lines}\n"
    )

# --- Sidebar: Controls & Sync ---
with st.sidebar:
    st.header("⚙️ SOC Controls")
    if st.button("🔄 Sync Latest Logs from AWS", width="stretch", type="primary"):
        with st.spinner("Pulling cowrie.json from AWS & enriching IPs..."):
            try:
                subprocess.run([sys.executable, "sync_logs.py"], check=True, capture_output=True, text=True)
                st.success("Synced all historical logs & updated!")
                st.rerun()
            except subprocess.CalledProcessError as e:
                err_msg = (e.stderr or "").strip() or str(e)
                st.error(f"Sync failed:\n{err_msg}")
            except Exception as e:
                st.error(f"Sync failed: {e}")

    if os.path.exists(LAST_SYNCED_FILE):
        with open(LAST_SYNCED_FILE, "r", encoding="utf-8") as lsf:
            last_sync_ts = lsf.read().strip()
        st.caption(f"🕒 Last synced: {last_sync_ts or 'Never'}")
    else:
        st.caption("🕒 Last synced: Never")

    if st.button("📦 Backup Logs to Telegram", width="stretch"):
        with st.spinner("Compressing cowrie.json & uploading to Telegram..."):
            try:
                subprocess.run(
                    [sys.executable, "sync_logs.py", "--backup-now"],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                st.success("Compressed log backup sent to Telegram!")
            except subprocess.CalledProcessError as e:
                err_msg = (e.stderr or "").strip() or str(e)
                st.error(f"Backup failed:\n{err_msg}")
            except Exception as e:
                st.error(f"Backup failed: {e}")

    st.divider()
    map_style = st.selectbox("🗺️ Map Style", ["OpenStreetMap", "Esri Satellite"])
    if os.path.exists(IOCS_FILE):
        with open(IOCS_FILE, "rb") as ioc_f:
            st.download_button(
                label="⬇️ Export Attack Indicators (.csv)",
                data=ioc_f.read(),
                file_name="iocs.csv",
                mime="text/csv",
                width="stretch",
            )
    else:
        st.download_button(
            label="⬇️ Export Attack Indicators (.csv)",
            data="",
            file_name="iocs.csv",
            mime="text/csv",
            width="stretch",
            disabled=True,
        )

st.title("🛡️ Cloud SSH/Telnet Honeypot — SOC Command Center")
st.caption(f"Live telemetry from AWS EC2 `fin-api-gw01` ({AWS_IP} • Sydney `ap-southeast-2`)")

if not os.path.exists(CSV_FILE):
    st.error("`enriched_attacks.csv` not found. Click **Sync Latest Logs from AWS** in the sidebar.")
    st.stop()

@st.cache_data
def load_attacks_df(csv_path, mtime):
    """Load enriched_attacks.csv with mtime-based cache invalidation."""
    return pd.read_csv(csv_path).fillna("")


df = load_attacks_df(CSV_FILE, os.path.getmtime(CSV_FILE))
if df.empty:
    st.warning("No attack events found yet.")
    st.stop()

# Ensure threat intel & classification columns exist even on older CSVs
for col, default_val in [
    ("blocklist_hit", "No"),
    ("blocklist_sources", "None"),
    ("open_ports", ""),
    ("shodan_tags", ""),
    ("known_cves", ""),
    ("cve_count", 0),
    ("actor_type", "🔍 Scanner/Recon"),
    ("session_duration_sec", 0.0),
]:
    if col not in df.columns:
        df[col] = default_val

# Parse timestamps for timeline (UTC-aware)
df["dt"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)

# Sidebar Time-Window, Country, Blocklist & Actor Filters
with st.sidebar:
    time_window = st.selectbox(
        "🕒 Time Window",
        ["All Time", "Last 24 Hours", "Last 7 Days", "Last 30 Days"],
    )
    countries = sorted(df["country"].unique().tolist())
    selected_countries = st.multiselect(
        "🌍 Filter by Country",
        countries,
        default=[],
        placeholder="All Countries (click to filter)",
    )
    blocklist_only = st.toggle("🔥 Known Malicious IPs Only", value=False)
    human_only = st.toggle("🧑‍💻 Likely Human Sessions Only", value=False)

filtered_df = df if not selected_countries else df[df["country"].isin(selected_countries)]
if time_window != "All Time":
    days_map = {"Last 24 Hours": 1, "Last 7 Days": 7, "Last 30 Days": 30}
    cutoff = pd.Timestamp.now(tz="UTC") - pd.Timedelta(days=days_map[time_window])
    filtered_df = filtered_df[filtered_df["dt"] >= cutoff]
if blocklist_only:
    filtered_df = filtered_df[filtered_df["blocklist_hit"] == "Yes"]
if human_only:
    filtered_df = filtered_df[filtered_df["actor_type"] == "🧑‍💻 Likely Human"]

if filtered_df.empty:
    st.warning("No events match the selected country filter.")
    st.stop()

# --- Trap File Breach Detection ---
decoy_hits = filtered_df[
    filtered_df["command"].str.contains(HONEYFILE_PATTERN, case=False, na=False)
]
if not decoy_hits.empty:
    st.error(
        f"🚨 **TRAP FILE BREACH DETECTED:** {len(decoy_hits)} command(s) accessed decoy production files "
        f"(`.env`, backups, or `.bash_history`) from {decoy_hits['src_ip'].nunique()} unique IP(s)!"
    )

# --- Top KPI Metrics (Balanced 4 + 4 Grid) ---
blocklisted_ips_count = filtered_df[filtered_df["blocklist_hit"] == "Yes"]["src_ip"].nunique()
human_sessions_count = (
    filtered_df[filtered_df["actor_type"] == "🧑‍💻 Likely Human"]["session"].nunique()
    if "session" in filtered_df.columns
    else 0
)
avg_session_duration_s = 0.0
if "session" in filtered_df.columns:
    valid_dt = filtered_df.dropna(subset=["dt"])
    valid_dt = valid_dt[valid_dt["session"] != ""]
    if not valid_dt.empty:
        sess_span = valid_dt.groupby("session")["dt"].agg(["min", "max"])
        durations = (sess_span["max"] - sess_span["min"]).dt.total_seconds()
        if not durations.empty:
            avg_session_duration_s = float(durations.mean())

r1c1, r1c2, r1c3, r1c4 = st.columns(4)
r1c1.metric("Total Attack Events", len(filtered_df))
r1c2.metric("Unique Attacker IPs", filtered_df["src_ip"].nunique())
r1c3.metric("Countries Detected", filtered_df[filtered_df["country"] != "Unknown"]["country"].nunique())
r1c4.metric("Commands Captured", len(filtered_df[filtered_df["event_type"] == "cowrie.command.input"]))

r2c1, r2c2, r2c3, r2c4 = st.columns(4)
r2c1.metric("Trap Files Opened", len(decoy_hits))
r2c2.metric("Known Malicious IPs", blocklisted_ips_count)
r2c3.metric("Likely Human Sessions", human_sessions_count)
r2c4.metric("Avg Session Duration", f"{avg_session_duration_s:.1f}s")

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
    popup="<b>Target Honeypot:</b> fin-api-gw01<br><b>Region:</b> AWS Sydney (ap-southeast-2)",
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

# --- Threat Analytics & Visual Intelligence ---
st.subheader("📊 Threat Analytics & Visual Intelligence")

tab_trends, tab_top, tab_mitre = st.tabs(
    [
        "📈 Attack Trends & Actor Breakdown",
        "🎯 Top Attackers (IPs & Countries)",
        "🛡️ MITRE Tactics & Credentials",
    ]
)

with tab_trends:
    col_trend, col_actor = st.columns([0.65, 0.35])
    with col_trend:
        with st.container(border=True):
            timeline = filtered_df.dropna(subset=["dt"]).set_index("dt").resample("h").size()
            if not timeline.empty:
                timeline_df = timeline.reset_index()
                timeline_df.columns = ["Timestamp", "Events"]
                fig_trend = px.area(
                    timeline_df,
                    x="Timestamp",
                    y="Events",
                    title="Attack Volume Over Time (Hourly)",
                )
                fig_trend.update_traces(
                    line=dict(color="#00D4FF", width=2),
                    fillcolor="rgba(0, 212, 255, 0.18)",
                )
                st.plotly_chart(style_plotly_fig(fig_trend), width="stretch")
            else:
                st.info("Not enough timestamp data yet.")

    with col_actor:
        with st.container(border=True):
            sess_actors = filtered_df[["session", "actor_type"]].drop_duplicates()
            actor_counts = sess_actors["actor_type"].value_counts().reset_index()
            actor_counts.columns = ["Actor Type", "Sessions"]
            total_sessions = int(actor_counts["Sessions"].sum())
            fig_actor = px.pie(
                actor_counts,
                names="Actor Type",
                values="Sessions",
                hole=0.58,
                title="Actor Classification",
                color_discrete_sequence=["#FF4B4B", "#00D4FF", "#F59E0B"],
            )
            style_plotly_fig(fig_actor)
            fig_actor.update_layout(
                legend=dict(orientation="h", yanchor="top", y=-0.08, xanchor="center", x=0.5),
                annotations=[
                    dict(
                        text=f"<b>{total_sessions}</b><br>Sessions",
                        x=0.5,
                        y=0.5,
                        font_size=14,
                        showarrow=False,
                    )
                ],
            )
            st.plotly_chart(fig_actor, width="stretch")

with tab_top:
    col_ips, col_ctry = st.columns(2)
    with col_ips:
        with st.container(border=True):
            ip_top = (
                filtered_df.groupby(["src_ip", "country"])
                .size()
                .reset_index(name="Events")
                .sort_values(by="Events", ascending=False)
                .head(10)
            )
            if not ip_top.empty:
                ip_top["Label"] = ip_top["src_ip"] + " (" + ip_top["country"] + ")"
                fig_ips = px.bar(
                    ip_top,
                    x="Events",
                    y="Label",
                    orientation="h",
                    text="Events",
                    title="Top 10 Attacking IPs",
                )
                fig_ips.update_traces(marker_color="#FF4B4B", textposition="outside", cliponaxis=False)
                st.plotly_chart(style_plotly_fig(fig_ips, horizontal_bar=True), width="stretch")
            else:
                st.info("No attacker IP data yet.")

    with col_ctry:
        with st.container(border=True):
            ctry_top = filtered_df["country"].value_counts().head(10).reset_index()
            ctry_top.columns = ["Country", "Events"]
            if not ctry_top.empty:
                fig_ctry = px.bar(
                    ctry_top,
                    x="Events",
                    y="Country",
                    orientation="h",
                    text="Events",
                    title="Top 10 Attacking Countries",
                )
                fig_ctry.update_traces(marker_color="#00D4FF", textposition="outside", cliponaxis=False)
                st.plotly_chart(style_plotly_fig(fig_ctry, horizontal_bar=True), width="stretch")
            else:
                st.info("No country data yet.")

with tab_mitre:
    with st.container(border=True):
        cmd_series = filtered_df[filtered_df["event_type"] == "cowrie.command.input"]["command"].astype(str)
        mitre_counts = {
            "T1059.004 Unix Shell": int(len(cmd_series)),
            "T1082 System Discovery": int(cmd_series.str.contains("uname|lscpu|cpuinfo", case=False, na=False).sum()),
            "T1087.001 Account Discovery": int(cmd_series.str.contains("whoami|/etc/passwd|\\bid\\b", case=False, na=False).sum()),
            "T1105 Ingress Tool Transfer": int(cmd_series.str.contains("wget|curl|tftp|ftpget", case=False, na=False).sum()),
            "T1562.004 Impair Defenses": int(cmd_series.str.contains("iptables|ufw", case=False, na=False).sum()),
            "T1552.001 Decoy Credentials": int(
                cmd_series.str.contains(HONEYFILE_PATTERN, case=False, na=False).sum()
            ),
        }
        mitre_df = pd.DataFrame(
            [{"Technique": k, "Commands": v} for k, v in mitre_counts.items() if v > 0]
        ).sort_values(by="Commands", ascending=False) if any(mitre_counts.values()) else pd.DataFrame()
        if not mitre_df.empty:
            fig_mitre = px.bar(
                mitre_df,
                x="Commands",
                y="Technique",
                orientation="h",
                text="Commands",
                title="Attacker Behavior — MITRE ATT&CK Tactics",
            )
            fig_mitre.update_traces(marker_color="#F59E0B", textposition="outside", cliponaxis=False)
            st.plotly_chart(style_plotly_fig(fig_mitre, horizontal_bar=True), width="stretch")
        else:
            st.info("No command-level MITRE techniques detected yet.")

    col_u, col_p = st.columns(2)
    with col_u:
        with st.container(border=True):
            user_series = filtered_df[filtered_df["username"] != ""]["username"].value_counts().head(10)
            if not user_series.empty:
                user_df = user_series.reset_index()
                user_df.columns = ["Username", "Attempts"]
                fig_users = px.bar(
                    user_df,
                    x="Attempts",
                    y="Username",
                    orientation="h",
                    text="Attempts",
                    title="Top 10 Attempted Usernames",
                )
                fig_users.update_traces(marker_color="#10B981", textposition="outside", cliponaxis=False)
                st.plotly_chart(style_plotly_fig(fig_users, horizontal_bar=True), width="stretch")
            else:
                st.info("No username attempts recorded yet.")

    with col_p:
        with st.container(border=True):
            pass_series = filtered_df[filtered_df["password"] != ""]["password"].value_counts().head(10)
            if not pass_series.empty:
                pass_df = pass_series.reset_index()
                pass_df.columns = ["Password", "Attempts"]
                fig_pass = px.bar(
                    pass_df,
                    x="Attempts",
                    y="Password",
                    orientation="h",
                    text="Attempts",
                    title="Top 10 Attempted Passwords",
                )
                fig_pass.update_traces(marker_color="#00D4FF", textposition="outside", cliponaxis=False)
                st.plotly_chart(style_plotly_fig(fig_pass, horizontal_bar=True), width="stretch")
            else:
                st.info("No password attempts recorded yet.")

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
        st.dataframe(cred_table, width="stretch", hide_index=True)
    else:
        st.info("No password login attempts recorded yet.")

with c2:
    st.subheader("💻 Recent Captured Commands (All Attackers)")
    cmds = filtered_df[filtered_df["event_type"] == "cowrie.command.input"][["timestamp", "src_ip", "country", "command"]]
    if not cmds.empty:
        st.dataframe(cmds.sort_values("timestamp", ascending=False).head(50), width="stretch", hide_index=True)
    else:
        st.info("No shell commands captured yet.")

st.divider()

# --- Downloaded Malware & Attack Links ---
st.subheader("🦠 Downloaded Malware & Attack Links")
if os.path.exists(PAYLOADS_FILE):
    payloads_df = pd.read_csv(PAYLOADS_FILE).fillna("")
    if not payloads_df.empty:
        payloads_df = payloads_df.sort_values("timestamp", ascending=False)
        st.dataframe(
            payloads_df,
            width="stretch",
            hide_index=True,
            column_config={
                "vt_link": st.column_config.LinkColumn("VirusTotal Pivot", display_text="Open in VT"),
                "url": st.column_config.TextColumn("Payload / Attack Link"),
                "shasum": st.column_config.TextColumn("SHA-256"),
            },
        )
    else:
        st.info("No downloaded malware or attack links captured yet.")
else:
    st.info("No downloaded malware or attack links captured yet. Run a log sync to extract attack indicators.")

st.divider()

# --- Individual Attacker & Session Inspector ---
st.subheader("🕵️ Individual Attacker & Session Inspector")

attacker_summary = (
    filtered_df[filtered_df["src_ip"] != ""]
    .groupby("src_ip", as_index=False)
    .agg(
        country=("country", "first"),
        city=("city", "first"),
        actor_type=("actor_type", "first"),
        malicious_ip=("blocklist_hit", "first"),
        events=("timestamp", "count"),
        sessions=("session", "nunique"),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
    )
)

with st.expander("🕒 View All Attackers Sorted by Time", expanded=False):
    st.dataframe(
        attacker_summary.sort_values("last_seen", ascending=False),
        width="stretch",
        hide_index=True,
    )

sort_col, ip_col = st.columns([1, 2])
with sort_col:
    ip_sort_mode = st.selectbox(
        "Sort Attackers By:",
        ["🕒 Most Recent (Last Seen)", "🕰️ Oldest First (First Seen)", "🔥 Most Active (Events)"],
    )

if ip_sort_mode == "🕒 Most Recent (Last Seen)":
    sorted_summary = attacker_summary.sort_values("last_seen", ascending=False)
elif ip_sort_mode == "🕰️ Oldest First (First Seen)":
    sorted_summary = attacker_summary.sort_values("first_seen", ascending=True)
else:
    sorted_summary = attacker_summary.sort_values("events", ascending=False)

ip_list = sorted_summary["src_ip"].tolist()
ip_labels = {
    row["src_ip"]: f"{row['src_ip']} — {row['country']} | {row['events']} events (Last: {str(row['last_seen'])[:19].replace('T', ' ')})"
    for _, row in sorted_summary.iterrows()
}
with ip_col:
    selected_ip = st.selectbox(
        "Select an Attacker IP to isolate their activity:",
        ip_list,
        format_func=lambda ip: ip_labels.get(ip, ip),
    )

ip_df = filtered_df[filtered_df["src_ip"] == selected_ip]
first_seen = ip_df["timestamp"].min()
last_seen = ip_df["timestamp"].max()
country = ip_df["country"].iloc[0]
city = ip_df["city"].iloc[0]
isp = ip_df["isp"].iloc[0]
bl_hit = ip_df["blocklist_hit"].iloc[0]
bl_sources = ip_df["blocklist_sources"].iloc[0]
open_ports = str(ip_df["open_ports"].iloc[0])
shodan_tags = str(ip_df["shodan_tags"].iloc[0])
known_cves = str(ip_df["known_cves"].iloc[0])
actor_type = str(ip_df["actor_type"].iloc[0])
session_count = ip_df["session"].nunique() if "session" in ip_df.columns else 1


def render_profile_card(label, value):
    return (
        '<div style="background-color:#1e293b;border:1px solid #334155;border-radius:8px;'
        'padding:10px 12px;margin-bottom:8px;">'
        f'<div style="font-size:0.75rem;color:#94a3b8;text-transform:uppercase;letter-spacing:0.04em;">{html_lib.escape(label)}</div>'
        f'<div style="font-size:0.95rem;color:#f8fafc;font-weight:600;word-break:break-word;margin-top:2px;">{html_lib.escape(str(value))}</div>'
        "</div>"
    )


p1, p2, p3, p4 = st.columns(4)
p1.markdown(render_profile_card("Location", f"{city}, {country}"), unsafe_allow_html=True)
p2.markdown(render_profile_card("ISP", isp), unsafe_allow_html=True)
p3.markdown(render_profile_card("Actor Classification", actor_type), unsafe_allow_html=True)
p4.markdown(render_profile_card("Sessions", session_count), unsafe_allow_html=True)

ti1, ti2, ti3, ti4 = st.columns(4)
ti1.markdown(
    render_profile_card("Known Malicious IP?", f"{bl_hit} ({bl_sources})" if bl_hit == "Yes" else "Clean (No)"),
    unsafe_allow_html=True,
)
ti2.markdown(render_profile_card("Attacker's Open Ports", open_ports if open_ports else "None"), unsafe_allow_html=True)
ti3.markdown(render_profile_card("Server Type (Shodan)", shodan_tags if shodan_tags else "None"), unsafe_allow_html=True)
ti4.markdown(render_profile_card("Known CVEs", known_cves if known_cves else "None"), unsafe_allow_html=True)

pv1, pv2, pv3, _ = st.columns([1, 1, 1, 3])
pv1.link_button("🔎 AbuseIPDB", f"https://www.abuseipdb.com/check/{selected_ip}", width="stretch")
pv2.link_button("🦠 VirusTotal", f"https://www.virustotal.com/gui/ip-address/{selected_ip}", width="stretch")
pv3.link_button("🛰️ Shodan", f"https://www.shodan.io/host/{selected_ip}", width="stretch")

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
        st.dataframe(ip_cmds.sort_values("timestamp", ascending=False), width="stretch", hide_index=True)
    else:
        st.info("This IP did not execute any shell commands (brute-force only).")

with tab2:
    creds_tried = view_df[(view_df["username"] != "") | (view_df["password"] != "")][["timestamp", "username", "password", "event_type"]]
    if not creds_tried.empty:
        st.dataframe(creds_tried.sort_values("timestamp", ascending=False), width="stretch", hide_index=True)
    else:
        st.info("No credentials recorded for this session.")

# --- Forensic Report Download ---
cmds_run = ip_df[ip_df["command"] != ""]["command"].tolist()
cmds_joined = " ".join(cmds_run)
creds_unique = ip_df[(ip_df["username"] != "") | (ip_df["password"] != "")][["username", "password"]].drop_duplicates()
touched_decoy = any(k in cmds_joined.lower() for k in HONEYFILE_KEYWORDS)

mitre_pairs = []
if not creds_unique.empty:
    mitre_pairs.append(("T1110.001", "Brute Force: Password Guessing"))
if any(c in cmds_joined for c in ["uname", "lscpu", "cpuinfo"]):
    mitre_pairs.append(("T1082", "System Information Discovery"))
if any(c in cmds_joined for c in ["whoami", "/etc/passwd", "id"]):
    mitre_pairs.append(("T1087.001", "Account Discovery"))
if any(c in cmds_joined for c in ["wget", "curl", "tftp", "ftpget"]):
    mitre_pairs.append(("T1105", "Ingress Tool Transfer"))
if any(c in cmds_joined for c in ["iptables", "ufw"]):
    mitre_pairs.append(("T1562.004", "Impair Defenses: Disable or Modify System Firewall"))
if touched_decoy:
    mitre_pairs.append(("T1552.001", "Unsecured Credentials: Credentials In Files (Decoy Accessed)"))
if cmds_run:
    mitre_pairs.append(("T1059.004", "Command and Scripting Interpreter: Unix Shell"))

ip_iocs_plain = []
if os.path.exists(IOCS_FILE):
    try:
        all_iocs_df = pd.read_csv(IOCS_FILE).fillna("")
        ip_iocs = all_iocs_df[
            (all_iocs_df["source_ip"] == selected_ip) & (all_iocs_df["indicator_type"] != "attacker_ip")
        ]
        for _, ioc_row in ip_iocs.iterrows():
            ip_iocs_plain.append(
                f"{ioc_row['indicator_type']}: {ioc_row['value']} | VT: {ioc_row['vt_pivot_url']} ({ioc_row['context']})"
            )
    except Exception:
        pass

report_ctx = {
    "ip": selected_ip,
    "city": city,
    "country": country,
    "isp": isp,
    "actor_type": actor_type,
    "first_seen": first_seen,
    "last_seen": last_seen,
    "total_events": len(ip_df),
    "touched_decoy": touched_decoy,
    "bl_hit": bl_hit,
    "bl_sources": bl_sources,
    "open_ports": open_ports,
    "shodan_tags": shodan_tags,
    "known_cves": known_cves,
    "mitre_pairs": mitre_pairs,
    "creds_text": creds_unique.to_string(index=False) if not creds_unique.empty else "None recorded",
    "cmds_run": cmds_run,
    "iocs_plain": ip_iocs_plain,
}

st.markdown("#### 📄 Export Forensic Incident Report")
report_format = st.radio(
    "Report Format",
    ["PDF (.pdf)", "Word (.docx)", "Notepad (.txt)"],
    horizontal=True,
)
safe_ip_name = selected_ip.replace(".", "_")

if report_format == "PDF (.pdf)":
    report_bytes = build_pdf_report(report_ctx)
    file_ext, mime_type = "pdf", "application/pdf"
elif report_format == "Word (.docx)":
    report_bytes = build_docx_report(report_ctx)
    file_ext = "docx"
    mime_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
else:
    report_bytes = build_txt_report(report_ctx)
    file_ext, mime_type = "txt", "text/plain"

st.download_button(
    label=f"⬇️ Download Forensic Report ({file_ext.upper()})",
    data=report_bytes,
    file_name=f"incident_report_{safe_ip_name}.{file_ext}",
    mime=mime_type,
)