#!/usr/bin/env python3
"""24/7 AWS-side Cowrie trap-file alerter and daily Telegram gzip backup runner."""

from datetime import datetime, timezone
import glob
import gzip
import html
import io
import json
import os
import shutil
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "tg_config.json")
ALERTED_FILE = os.path.join(BASE_DIR, "alerted_sessions.json")
LAST_BACKUP_FILE = os.path.join(BASE_DIR, "last_tg_backup.txt")
LOG_GLOB = "/home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*"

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


def load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def send_telegram_message(token, chat_id, text):
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except Exception as exc:
        print(f"[WARN] Telegram message failed: {exc}")
        return False


def send_telegram_document(token, chat_id, filename, file_bytes, caption):
    boundary = "----CowrieBackupBoundary7MA4YWxkTrZu0gW"
    parts = []
    for name, val in [("chat_id", str(chat_id)), ("caption", caption)]:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            f"{val}\r\n".encode("utf-8")
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="document"; filename="{filename}"\r\n'
        f"Content-Type: application/gzip\r\n\r\n".encode("utf-8")
        + file_bytes
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )
    body = b"".join(parts)
    url = f"https://api.telegram.org/bot{token}/sendDocument"
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status == 200
    except Exception as exc:
        print(f"[WARN] Telegram document upload failed: {exc}")
        return False


def main():
    cfg = load_json(CONFIG_FILE, {})
    token = str(cfg.get("telegram_bot_token", "")).strip()
    chat_id = str(cfg.get("telegram_chat_id", "")).strip()
    if not token or not chat_id:
        print("[ERROR] Missing telegram_bot_token or telegram_chat_id in tg_config.json")
        return

    log_files = sorted(glob.glob(LOG_GLOB))
    if not log_files:
        return

    alerted = set(load_json(ALERTED_FILE, []))
    seen_keys = set()
    raw_lines = []

    for path in log_files:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if not s:
                        continue
                    raw_lines.append(s)
                    try:
                        ev = json.loads(s)
                    except json.JSONDecodeError:
                        continue

                    if ev.get("eventid") != "cowrie.command.input":
                        continue

                    cmd = ev.get("input") or ""
                    if not cmd or not any(kw in cmd.lower() for kw in HONEYFILE_KEYWORDS):
                        continue

                    ts = ev.get("timestamp") or ""
                    sess = ev.get("session") or ""
                    ip = ev.get("src_ip") or ""
                    key = f"{sess}|{ts}|{cmd}"
                    if key in alerted or key in seen_keys:
                        continue
                    seen_keys.add(key)

                    msg = (
                        f"🚨 <b>TRAP FILE BREACH DETECTED</b> (<code>fin-api-gw01</code>)\n\n"
                        f"<b>Attacker IP:</b> <code>{html.escape(ip)}</code>\n"
                        f"<b>Session ID:</b> <code>{html.escape(sess)}</code>\n"
                        f"<b>Timestamp:</b> {html.escape(ts)}\n\n"
                        f"<b>Command Executed:</b>\n<code>{html.escape(cmd)}</code>\n\n"
                        f"🔎 <a href=\"https://www.abuseipdb.com/check/{html.escape(ip)}\">AbuseIPDB</a> | "
                        f"<a href=\"https://www.shodan.io/host/{html.escape(ip)}\">Shodan</a>"
                    )
                    if send_telegram_message(token, chat_id, msg):
                        alerted.add(key)
                        save_json(ALERTED_FILE, sorted(alerted))
        except OSError:
            continue

    # Daily compressed log backup directly from EC2
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    last_backup = ""
    if os.path.exists(LAST_BACKUP_FILE):
        with open(LAST_BACKUP_FILE, "r", encoding="utf-8") as f:
            last_backup = f.read().strip()

    if last_backup != today and raw_lines:
        buf = io.BytesIO()
        raw_bytes = ("\n".join(raw_lines) + "\n").encode("utf-8")
        with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz:
            gz.write(raw_bytes)
        gz_bytes = buf.getvalue()
        if len(gz_bytes) <= 48 * 1024 * 1024:
            fname = f"cowrie_ec2_backup_{today}.json.gz"
            caption = (
                f"📦 24/7 EC2 Log Backup (fin-api-gw01) — {today}\n"
                f"Compressed: {len(gz_bytes)/1024:.1f} KB | Raw: {len(raw_bytes)/(1024*1024):.2f} MB"
            )
            if send_telegram_document(token, chat_id, fname, gz_bytes, caption):
                with open(LAST_BACKUP_FILE, "w", encoding="utf-8") as f:
                    f.write(today + "\n")


if __name__ == "__main__":
    main()
