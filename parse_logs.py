import hashlib
import html
import ipaddress
import json
import os
import re
import statistics
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

import pandas as pd
import requests

LOG_FILE = "cowrie.json"
GEOIP_CACHE_FILE = "geoip_cache.json"
INTEL_CACHE_FILE = "intel_cache.json"
ALERTED_SESSIONS_FILE = "alerted_sessions.json"
CONFIG_FILE = "config.json"
THREAT_FEEDS_DIR = "threat_feeds"

OUTPUT_CSV = "enriched_attacks.csv"
IOCS_CSV = "iocs.csv"
PAYLOADS_CSV = "payloads.csv"

INTEL_CACHE_TTL_DAYS = 7
FEED_CACHE_TTL_HOURS = 24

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

THREAT_FEEDS = {
    "FireHOL_L1": {
        "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "path": os.path.join(THREAT_FEEDS_DIR, "firehol_level1.netset"),
    },
    "FeodoTracker": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "path": os.path.join(THREAT_FEEDS_DIR, "feodo_ipblocklist.txt"),
    },
}

URL_REGEX = re.compile(r"(?:https?|ftp)://[^\s'\"`;|&<>]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

NOISE_IPS = {"1.1.1.1", "8.8.8.8", "8.8.4.4", "127.0.0.1", "0.0.0.0"}

BOT_SUBSTRINGS = (
    "/bin/busybox",
    "wget.sh",
    "tftp",
    'echo -ne "\\x7f\\x45"',
    "echo -ne '\\x7f\\x45'",
    "cd /tmp || cd /var/run",
)
BOT_WORD_REGEX = re.compile(r"\b(?:enable|system|shell)\b", re.IGNORECASE)
HUMAN_WORD_REGEX = re.compile(r"\b(?:ls|cd|cat|pwd|whoami|uname|ps|id)\b", re.IGNORECASE)


def load_json_file(path, default):
    """Load JSON from disk, returning default on missing or corrupt files."""
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def save_json_file(path, data):
    """Write JSON data to disk with UTF-8 encoding."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def is_external_ipv4(ip_str):
    """Return True if ip_str is a valid, globally routable IPv4 address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.version == 4
            and not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            )
        )
    except ValueError:
        return False


def batch_geoip(ips, geo_cache, http_session=None):
    """Batch-enrich uncached IPs via ip-api.com/batch (up to 100 IPs per request)."""
    uncached = [ip for ip in ips if ip and ip not in geo_cache]
    if not uncached:
        return
    sess = http_session or requests
    for idx in range(0, len(uncached), 100):
        chunk = uncached[idx : idx + 100]
        try:
            resp = sess.post("http://ip-api.com/batch", json=chunk, timeout=10)
            if resp.status_code == 200:
                results = resp.json()
                if isinstance(results, list) and len(results) == len(chunk):
                    for ip, item in zip(chunk, results):
                        if item.get("status") == "success":
                            geo_cache[ip] = {
                                "country": item.get("country") or "Unknown",
                                "city": item.get("city") or "Unknown",
                                "lat": item.get("lat") if item.get("lat") is not None else 0.0,
                                "lon": item.get("lon") if item.get("lon") is not None else 0.0,
                                "isp": item.get("isp") or "Unknown",
                            }
                        else:
                            geo_cache[ip] = {
                                "country": "Unknown",
                                "city": "Unknown",
                                "lat": 0.0,
                                "lon": 0.0,
                                "isp": "Unknown",
                            }
                    continue
        except Exception:
            pass
        for ip in chunk:
            get_geoip(ip, geo_cache)


def get_geoip(ip, geo_cache):
    """Fetch and cache GeoIP metadata for an IP via ip-api.com."""
    if not ip:
        return {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "Unknown"}
    if ip in geo_cache:
        return geo_cache[ip]
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=5).json()
        if resp.get("status") == "success":
            data = {
                "country": resp.get("country", "Unknown"),
                "city": resp.get("city", "Unknown"),
                "lat": resp.get("lat", 0.0),
                "lon": resp.get("lon", 0.0),
                "isp": resp.get("isp", "Unknown"),
            }
        else:
            data = {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "Unknown"}
        geo_cache[ip] = data
        time.sleep(1.4)
        return data
    except Exception:
        return {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "Unknown"}


def is_cache_fresh(iso_timestamp, max_age):
    """Check whether an ISO timestamp is within max_age of current UTC time."""
    if not iso_timestamp:
        return False
    try:
        cached_dt = datetime.fromisoformat(iso_timestamp)
        if cached_dt.tzinfo is None:
            cached_dt = cached_dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - cached_dt) < max_age
    except ValueError:
        return False


def get_shodan_intel(ip, intel_cache, http_session=None):
    """Query Shodan InternetDB (keyless) for open ports, tags, CVEs, and hostnames."""
    empty_intel = {
        "open_ports": "",
        "shodan_tags": "",
        "known_cves": "",
        "cve_count": 0,
        "hostnames": "",
    }
    if not ip or not is_external_ipv4(ip):
        return empty_intel

    cached = intel_cache.get(ip)
    if cached and is_cache_fresh(cached.get("cached_at"), timedelta(days=INTEL_CACHE_TTL_DAYS)):
        return {
            "open_ports": cached.get("open_ports", ""),
            "shodan_tags": cached.get("shodan_tags", ""),
            "known_cves": cached.get("known_cves", ""),
            "cve_count": int(cached.get("cve_count", 0)),
            "hostnames": cached.get("hostnames", ""),
        }

    result = dict(empty_intel)
    sess = http_session or requests
    try:
        resp = sess.get(f"https://internetdb.shodan.io/{ip}", timeout=5)
        if resp.status_code == 200:
            payload = resp.json()
            ports = payload.get("ports") or []
            tags = payload.get("tags") or []
            vulns = payload.get("vulns") or []
            hostnames = payload.get("hostnames") or []
            result = {
                "open_ports": ", ".join(str(p) for p in ports),
                "shodan_tags": ", ".join(str(t) for t in tags),
                "known_cves": ", ".join(str(v) for v in vulns),
                "cve_count": len(vulns),
                "hostnames": ", ".join(str(h) for h in hostnames),
            }
    except Exception:
        pass

    intel_cache[ip] = {
        **result,
        "cached_at": datetime.now(timezone.utc).isoformat(),
    }
    return result


def refresh_threat_feeds():
    """Download threat feeds into threat_feeds/ if missing or older than 24 hours."""
    os.makedirs(THREAT_FEEDS_DIR, exist_ok=True)
    loaded_feeds = {}

    for feed_name, meta in THREAT_FEEDS.items():
        path = meta["path"]
        needs_refresh = True
        if os.path.exists(path):
            mtime = datetime.fromtimestamp(os.path.getmtime(path), tz=timezone.utc)
            if (datetime.now(timezone.utc) - mtime) < timedelta(hours=FEED_CACHE_TTL_HOURS):
                needs_refresh = False

        if needs_refresh:
            try:
                resp = requests.get(meta["url"], timeout=15)
                if resp.status_code == 200 and resp.text.strip():
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(resp.text)
            except Exception as exc:
                print(f"[WARN] Could not refresh feed {feed_name}: {exc}")

        exact_ips = set()
        cidrs = []
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line or line.startswith("#"):
                            continue
                        # Strip inline comments if present
                        token = line.split("#", 1)[0].strip()
                        if not token:
                            continue
                        try:
                            if "/" in token:
                                net = ipaddress.ip_network(token, strict=False)
                                if net.version == 4:
                                    if net.prefixlen == 32:
                                        exact_ips.add(int(net.network_address))
                                    else:
                                        cidrs.append(net)
                            else:
                                addr = ipaddress.ip_address(token)
                                if addr.version == 4:
                                    exact_ips.add(int(addr))
                        except ValueError:
                            continue
            except OSError as exc:
                print(f"[WARN] Could not read feed {feed_name}: {exc}")

        loaded_feeds[feed_name] = (exact_ips, cidrs)

    return loaded_feeds


def check_ip_blocklists(ip, loaded_feeds):
    """Check an IP against loaded threat feeds; return ('Yes'/'No', sources_str)."""
    if not ip:
        return "No", "None"
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return "No", "None"
    except ValueError:
        return "No", "None"

    addr_int = int(addr)
    hits = []
    for feed_name, (exact_ips, cidrs) in loaded_feeds.items():
        if addr_int in exact_ips:
            hits.append(feed_name)
            continue
        for net in cidrs:
            if addr in net:
                hits.append(feed_name)
                break

    if hits:
        return "Yes", ", ".join(hits)
    return "No", "None"


def is_valid_telegram_config(config):
    """Verify Telegram credentials exist and are not placeholder values."""
    token = str(config.get("telegram_bot_token", "")).strip()
    chat_id = str(config.get("telegram_chat_id", "")).strip()
    if not token or not chat_id:
        return False, "", ""
    placeholders = ("YOUR_", "<", "CHANGEME", "EXAMPLE")
    if any(token.upper().startswith(p) or chat_id.upper().startswith(p) for p in placeholders):
        return False, "", ""
    return True, token, chat_id


def send_telegram_alert(token, chat_id, alert_data):
    """Send a formatted HTML Telegram alert for a honeyfile breach."""
    ip = alert_data["src_ip"]
    ip_escaped = html.escape(ip)
    location_escaped = html.escape(f"{alert_data['city']}, {alert_data['country']}")
    isp_escaped = html.escape(alert_data["isp"])
    blocklist_str = (
        f"{alert_data['blocklist_hit']} ({alert_data['blocklist_sources']})"
        if alert_data["blocklist_hit"] == "Yes"
        else "No"
    )
    tags_str = alert_data["shodan_tags"] if alert_data["shodan_tags"] else "None"
    session_escaped = html.escape(alert_data["session"])
    ts_escaped = html.escape(alert_data["timestamp"])
    cmd_escaped = html.escape(alert_data["command"])

    message = (
        f"🚨 <b>TRAP FILE BREACH DETECTED</b> (<code>fin-api-gw01</code>)\n\n"
        f"<b>Attacker IP:</b> <code>{ip_escaped}</code>\n"
        f"<b>Location:</b> {location_escaped}\n"
        f"<b>ISP:</b> {isp_escaped}\n"
        f"<b>Known Malicious IP?:</b> {html.escape(blocklist_str)}\n"
        f"<b>Server Type (Shodan):</b> {html.escape(tags_str)}\n"
        f"<b>Session ID:</b> <code>{session_escaped}</code>\n"
        f"<b>Timestamp:</b> {ts_escaped}\n\n"
        f"<b>Command Executed:</b>\n<code>{cmd_escaped}</code>\n\n"
        f"🔎 <a href=\"https://www.abuseipdb.com/check/{ip_escaped}\">AbuseIPDB</a> | "
        f"<a href=\"https://www.shodan.io/host/{ip_escaped}\">Shodan</a>"
    )

    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={
                "chat_id": chat_id,
                "text": message,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=10,
        )
        return resp.status_code == 200
    except Exception as exc:
        print(f"[WARN] Telegram alert failed: {exc}")
        return False


def is_noise_url(url):
    """Return True if URL points to a known benign/DNS noise IP."""
    try:
        host = urllib.parse.urlparse(url).hostname or ""
        return host in NOISE_IPS
    except Exception:
        return False


def vt_url_for_indicator(indicator_type, value):
    """Build VirusTotal pivot URL without 404s for unseen hashes or raw URLs."""
    if indicator_type == "attacker_ip":
        return f"https://www.virustotal.com/gui/ip-address/{value}"
    if indicator_type == "payload_sha256":
        return f"https://www.virustotal.com/gui/search/{value}"
    # c2_url: link to IP if host is IPv4, otherwise URL SHA-256
    try:
        host = urllib.parse.urlparse(value).hostname or ""
        if host:
            addr = ipaddress.ip_address(host)
            if addr.version == 4:
                return f"https://www.virustotal.com/gui/ip-address/{host}"
    except ValueError:
        pass
    url_sha256 = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"https://www.virustotal.com/gui/url/{url_sha256}"


def parse_iso_dt(ts_str):
    """Parse Cowrie ISO timestamp into a timezone-aware datetime or None."""
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def classify_sessions(raw_events):
    """Classify each session into Automated Bot, Likely Human, or Scanner/Recon."""
    session_data = {}
    for event in raw_events:
        sess = event.get("session", "")
        if not sess:
            continue
        bucket = session_data.setdefault(sess, {"all_ts": [], "cmds": []})
        dt = parse_iso_dt(event.get("timestamp", ""))
        if dt is not None:
            bucket["all_ts"].append(dt)
        if event.get("eventid") == "cowrie.command.input":
            bucket["cmds"].append((dt, event.get("input", "")))

    classifications = {}
    for sess, info in session_data.items():
        all_ts = info["all_ts"]
        duration_sec = round((max(all_ts) - min(all_ts)).total_seconds(), 2) if len(all_ts) >= 2 else 0.0
        cmds = info["cmds"]

        if not cmds:
            actor_type = "🔍 Scanner/Recon"
        else:
            cmd_ts = sorted(dt for dt, _ in cmds if dt is not None)
            gaps = [(t2 - t1).total_seconds() for t1, t2 in zip(cmd_ts, cmd_ts[1:])]
            median_gap = statistics.median(gaps) if gaps else None

            cmd_texts = [c for _, c in cmds if c]
            has_bot_sig = any(
                any(sig in c.lower() for sig in BOT_SUBSTRINGS) or bool(BOT_WORD_REGEX.search(c))
                for c in cmd_texts
            )
            has_human_sig = any(
                any(kw in c.lower() for kw in HONEYFILE_KEYWORDS) or bool(HUMAN_WORD_REGEX.search(c))
                for c in cmd_texts
            )

            if has_bot_sig or (median_gap is not None and median_gap < 0.5):
                actor_type = "🤖 Automated Bot"
            elif (median_gap is not None and median_gap >= 1.5) or has_human_sig:
                actor_type = "🧑‍💻 Likely Human"
            else:
                actor_type = "🤖 Automated Bot"

        classifications[sess] = {
            "actor_type": actor_type,
            "session_duration_sec": duration_sec,
        }

    return classifications


def main():
    if not os.path.exists(LOG_FILE):
        print(f"[ERROR] {LOG_FILE} not found.")
        return

    geo_cache = load_json_file(GEOIP_CACHE_FILE, {})
    intel_cache = load_json_file(INTEL_CACHE_FILE, {})
    alerted_sessions = set(load_json_file(ALERTED_SESSIONS_FILE, []))
    config = load_json_file(CONFIG_FILE, {})

    tg_enabled, tg_token, tg_chat_id = is_valid_telegram_config(config)
    loaded_feeds = refresh_threat_feeds()

    target_events = {
        "cowrie.login.failed",
        "cowrie.login.success",
        "cowrie.command.input",
        "cowrie.session.file_download",
    }

    seen_lines = set()
    seen_event_keys = set()
    raw_events = []

    with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line in seen_lines:
                continue
            seen_lines.add(line)

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            event_id = event.get("eventid", "")
            if event_id not in target_events:
                continue

            dedup_key = (
                event.get("timestamp") or "",
                event.get("session") or "",
                event_id,
                (event.get("input") or "") or (event.get("message") or ""),
                event.get("username") or "",
                event.get("password") or "",
                event.get("url") or "",
            )
            if dedup_key in seen_event_keys:
                continue
            seen_event_keys.add(dedup_key)
            raw_events.append(event)

    unique_ips = sorted({e.get("src_ip", "") for e in raw_events if e.get("src_ip", "")})
    session_meta = classify_sessions(raw_events)

    http_session = requests.Session()
    batch_geoip(unique_ips, geo_cache, http_session=http_session)

    ip_enrichment = {}
    for ip in unique_ips:
        geo = get_geoip(ip, geo_cache)
        shodan = get_shodan_intel(ip, intel_cache, http_session=http_session)
        bl_hit, bl_sources = check_ip_blocklists(ip, loaded_feeds)
        ip_enrichment[ip] = {
            **geo,
            **shodan,
            "blocklist_hit": bl_hit,
            "blocklist_sources": bl_sources,
        }

    records = []
    ioc_map = {}  # (indicator_type, value) -> dict
    payload_map = {}  # (session, url) -> dict (preferring non-empty shasum)

    def register_ioc(indicator_type, value, source_ip, context, first_seen):
        if not value:
            return
        key = (indicator_type, value)
        if key not in ioc_map:
            ioc_map[key] = {
                "indicator_type": indicator_type,
                "value": value,
                "source_ip": source_ip,
                "context": context,
                "vt_pivot_url": vt_url_for_indicator(indicator_type, value),
                "first_seen": first_seen,
            }
        else:
            if first_seen and (not ioc_map[key]["first_seen"] or first_seen < ioc_map[key]["first_seen"]):
                ioc_map[key]["first_seen"] = first_seen

    for event in raw_events:
        ip = event.get("src_ip") or ""
        ts = event.get("timestamp") or ""
        session = event.get("session") or ""
        event_id = event.get("eventid") or ""
        cmd = event.get("input") or ""
        dl_url = event.get("url") or ""
        shasum = event.get("shasum") or ""
        outfile = event.get("outfile") or ""

        enrich = ip_enrichment.get(
            ip,
            {
                "country": "Unknown",
                "city": "Unknown",
                "lat": 0.0,
                "lon": 0.0,
                "isp": "Unknown",
                "open_ports": "",
                "shodan_tags": "",
                "known_cves": "",
                "cve_count": 0,
                "hostnames": "",
                "blocklist_hit": "No",
                "blocklist_sources": "None",
            },
        )

        sess_info = session_meta.get(
            session,
            {"actor_type": "🔍 Scanner/Recon", "session_duration_sec": 0.0},
        )

        records.append(
            {
                "timestamp": ts,
                "session": session,
                "src_ip": ip,
                "event_type": event_id,
                "username": event.get("username") or "",
                "password": event.get("password") or "",
                "command": cmd,
                "download_url": dl_url,
                "country": enrich["country"],
                "city": enrich["city"],
                "lat": enrich["lat"],
                "lon": enrich["lon"],
                "isp": enrich["isp"],
                "blocklist_hit": enrich["blocklist_hit"],
                "blocklist_sources": enrich["blocklist_sources"],
                "open_ports": enrich["open_ports"],
                "shodan_tags": enrich["shodan_tags"],
                "known_cves": enrich["known_cves"],
                "cve_count": enrich["cve_count"],
                "hostnames": enrich["hostnames"],
                "actor_type": sess_info["actor_type"],
                "session_duration_sec": sess_info["session_duration_sec"],
            }
        )

        if ip and ip not in NOISE_IPS:
            ip_context_parts = []
            if enrich["blocklist_hit"] == "Yes":
                ip_context_parts.append(f"Blocklist: {enrich['blocklist_sources']}")
            if enrich["shodan_tags"]:
                ip_context_parts.append(f"Shodan tags: {enrich['shodan_tags']}")
            ip_context = " | ".join(ip_context_parts) if ip_context_parts else f"{enrich['city']}, {enrich['country']}"
            register_ioc("attacker_ip", ip, ip, ip_context, ts)

        def register_payload(p_ts, p_ip, p_sess, p_url, p_sha):
            if p_url and is_noise_url(p_url):
                return
            pkey = (p_sess, p_url)
            vt_link = (
                vt_url_for_indicator("payload_sha256", p_sha)
                if p_sha
                else vt_url_for_indicator("c2_url", p_url)
            )
            entry = {
                "timestamp": p_ts,
                "src_ip": p_ip,
                "session": p_sess,
                "url": p_url,
                "shasum": p_sha,
                "vt_link": vt_link,
            }
            existing = payload_map.get(pkey)
            if existing is None or (not existing["shasum"] and p_sha):
                payload_map[pkey] = entry

        # Source 1: File download events
        if event_id == "cowrie.session.file_download":
            if dl_url and not is_noise_url(dl_url):
                register_ioc("c2_url", dl_url, ip, f"File download ({outfile or 'payload'})", ts)
            if shasum and not (dl_url and is_noise_url(dl_url)):
                register_ioc("payload_sha256", shasum, ip, f"Downloaded from {dl_url or 'unknown'}", ts)
            if dl_url or shasum:
                register_payload(ts, ip, session, dl_url, shasum)

        # Source 2: Command input URLs, external IPs, and Honeyfile alerts
        if event_id == "cowrie.command.input" and cmd:
            snippet = cmd[:120] + ("..." if len(cmd) > 120 else "")
            found_urls = URL_REGEX.findall(cmd)
            for raw_url in found_urls:
                clean_url = raw_url.rstrip(".,)]}>")
                if is_noise_url(clean_url):
                    continue
                register_ioc("c2_url", clean_url, ip, f"Command: {snippet}", ts)
                register_payload(ts, ip, session, clean_url, "")

            for raw_ip in IPV4_REGEX.findall(cmd):
                if is_external_ipv4(raw_ip) and raw_ip not in NOISE_IPS:
                    register_ioc("attacker_ip", raw_ip, ip, f"Referenced in command: {snippet}", ts)

            # Telegram Honeyfile Breach Alerting
            if tg_enabled and any(kw in cmd.lower() for kw in HONEYFILE_KEYWORDS):
                alert_key = f"{session}|{ts}|{cmd}"
                if alert_key not in alerted_sessions:
                    alert_data = {
                        "src_ip": ip,
                        "city": enrich["city"],
                        "country": enrich["country"],
                        "isp": enrich["isp"],
                        "blocklist_hit": enrich["blocklist_hit"],
                        "blocklist_sources": enrich["blocklist_sources"],
                        "shodan_tags": enrich["shodan_tags"],
                        "session": session,
                        "timestamp": ts,
                        "command": cmd,
                    }
                    if send_telegram_alert(tg_token, tg_chat_id, alert_data):
                        alerted_sessions.add(alert_key)
                        save_json_file(ALERTED_SESSIONS_FILE, sorted(alerted_sessions))

    save_json_file(GEOIP_CACHE_FILE, geo_cache)
    save_json_file(INTEL_CACHE_FILE, intel_cache)
    save_json_file(ALERTED_SESSIONS_FILE, sorted(alerted_sessions))

    df = pd.DataFrame(records)
    df.to_csv(OUTPUT_CSV, index=False)

    ioc_cols = ["indicator_type", "value", "source_ip", "context", "vt_pivot_url", "first_seen"]
    iocs_df = pd.DataFrame(list(ioc_map.values()), columns=ioc_cols)
    iocs_df.to_csv(IOCS_CSV, index=False)

    payload_cols = ["timestamp", "src_ip", "session", "url", "shasum", "vt_link"]
    payloads_df = pd.DataFrame(list(payload_map.values()), columns=payload_cols)
    payloads_df.to_csv(PAYLOADS_CSV, index=False)

    print(
        f"Done! Parsed {len(df)} unique events from {len(unique_ips)} unique IPs. "
        f"Exported {len(iocs_df)} IOCs and {len(payloads_df)} payload entries."
    )


if __name__ == "__main__":
    main()
