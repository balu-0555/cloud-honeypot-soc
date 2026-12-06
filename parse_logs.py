import json
import time
import os
import requests
import pandas as pd

LOG_FILE = "cowrie.json"
CACHE_FILE = "geoip_cache.json"
OUTPUT_CSV = "enriched_attacks.csv"

geo_cache = json.load(open(CACHE_FILE, "r")) if os.path.exists(CACHE_FILE) else {}

def get_geoip(ip):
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
                "isp": resp.get("isp", "Unknown")
            }
        else:
            data = {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "Unknown"}
        geo_cache[ip] = data
        time.sleep(1.4)
        return data
    except Exception:
        return {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "Unknown"}

records = []
with open(LOG_FILE, "r", encoding="utf-8") as f:
    for line in f:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        event_id = event.get("eventid", "")
        if event_id in [
            "cowrie.login.failed",
            "cowrie.login.success",
            "cowrie.command.input",
            "cowrie.session.file_download"
        ]:
            ip = event.get("src_ip", "")
            geo = get_geoip(ip)
            records.append({
                "timestamp": event.get("timestamp", ""),
                "session": event.get("session", ""),
                "src_ip": ip,
                "event_type": event_id,
                "username": event.get("username", ""),
                "password": event.get("password", ""),
                "command": event.get("input", ""),
                "download_url": event.get("url", ""),
                "country": geo["country"],
                "city": geo["city"],
                "lat": geo["lat"],
                "lon": geo["lon"],
                "isp": geo["isp"]
            })

with open(CACHE_FILE, "w") as f:
    json.dump(geo_cache, f, indent=2)

df = pd.DataFrame(records)
df.to_csv(OUTPUT_CSV, index=False)
print(f"Done! Parsed {len(df)} events from {df['src_ip'].nunique() if not df.empty else 0} unique IPs.")