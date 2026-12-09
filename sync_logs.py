import argparse
from datetime import datetime
import gzip
import io
import json
import os
import shutil
import subprocess
import sys

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
COWRIE_LOG = os.path.join(BASE_DIR, "cowrie.json")
COWRIE_GZ_TMP = os.path.join(BASE_DIR, "cowrie.json.gz.tmp")
COWRIE_TMP = os.path.join(BASE_DIR, "cowrie.json.tmp")
PARSE_SCRIPT = os.path.join(BASE_DIR, "parse_logs.py")
LAST_SYNCED_FILE = os.path.join(BASE_DIR, "last_synced.txt")
LAST_TG_BACKUP_FILE = os.path.join(BASE_DIR, "last_tg_backup.txt")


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


def backup_logs_to_telegram(config, force=False):
    """Compress local cowrie.json and send a daily backup archive to Telegram."""
    ok, token, chat_id = is_valid_telegram_config(config)
    if not ok or not os.path.exists(COWRIE_LOG):
        return False

    today_str = datetime.now().strftime("%Y-%m-%d")
    if not force and os.path.exists(LAST_TG_BACKUP_FILE):
        with open(LAST_TG_BACKUP_FILE, "r", encoding="utf-8") as f:
            if f.read().strip() == today_str:
                return False

    raw_size = os.path.getsize(COWRIE_LOG)
    if raw_size == 0:
        return False

    buf = io.BytesIO()
    with open(COWRIE_LOG, "rb") as src, gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9) as gz:
        shutil.copyfileobj(src, gz)
    gz_bytes = buf.getvalue()
    gz_size_kb = len(gz_bytes) / 1024.0
    raw_size_mb = raw_size / (1024.0 * 1024.0)

    if len(gz_bytes) > 48 * 1024 * 1024:
        print("[WARN] Compressed cowrie.json exceeds 48 MB Telegram upload limit; skipping.", file=sys.stderr)
        return False

    filename = f"cowrie_backup_{today_str}.json.gz"
    caption = (
        f"📦 Honeypot Log Backup (fin-api-gw01) — {today_str}\n"
        f"Compressed: {gz_size_kb:.1f} KB | Raw: {raw_size_mb:.2f} MB"
    )

    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{token}/sendDocument",
            data={"chat_id": chat_id, "caption": caption},
            files={"document": (filename, gz_bytes, "application/gzip")},
            timeout=30,
        )
        if resp.status_code == 200:
            with open(LAST_TG_BACKUP_FILE, "w", encoding="utf-8") as f:
                f.write(today_str + "\n")
            print(f"Telegram backup sent: {filename} ({gz_size_kb:.1f} KB)")
            return True
        print(f"[WARN] Telegram backup failed (HTTP {resp.status_code}): {resp.text}", file=sys.stderr)
    except Exception as exc:
        print(f"[WARN] Telegram backup error: {exc}", file=sys.stderr)
    return False


def main():
    parser = argparse.ArgumentParser(description="Sync Cowrie logs from AWS and run enrichment.")
    parser.add_argument("--backup-now", action="store_true", help="Only send compressed cowrie.json backup to Telegram.")
    args = parser.parse_args()

    if not os.path.exists(CONFIG_FILE):
        print(f"config.json not found at {CONFIG_FILE}", file=sys.stderr)
        sys.exit(1)

    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        config = json.load(f)

    if args.backup_now:
        if not backup_logs_to_telegram(config, force=True):
            print("Telegram backup failed or Telegram credentials are not configured.", file=sys.stderr)
            sys.exit(1)
        return

    aws_ip = config.get("aws_ip", "YOUR_EC2_PUBLIC_IP")
    aws_port = str(config.get("aws_port", "22"))
    pem_path = os.path.join(
        os.path.expanduser("~"),
        "Downloads",
        config.get("pem_filename", "aws-honeypot.pem"),
    )

    if not os.path.exists(pem_path):
        print(f"SSH key not found at {pem_path}", file=sys.stderr)
        sys.exit(1)

    ssh_cmd = [
        "ssh",
        "-i",
        pem_path,
        "-p",
        aws_port,
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "StrictHostKeyChecking=accept-new",
        f"ubuntu@{aws_ip}",
        "gzip -c /home/cowrie/my-honeypot/var/log/cowrie/cowrie.json*",
    ]

    try:
        with open(COWRIE_GZ_TMP, "wb") as gz_out:
            subprocess.run(ssh_cmd, check=True, stdout=gz_out, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.decode("utf-8", errors="replace").strip() if exc.stderr else str(exc)
        if os.path.exists(COWRIE_GZ_TMP):
            os.remove(COWRIE_GZ_TMP)
        print(f"SSH sync failed: {err}", file=sys.stderr)
        sys.exit(exc.returncode or 1)

    try:
        with gzip.open(COWRIE_GZ_TMP, "rb") as gz_in, open(COWRIE_TMP, "wb") as raw_out:
            shutil.copyfileobj(gz_in, raw_out)
        if os.path.getsize(COWRIE_TMP) == 0:
            raise ValueError("Downloaded cowrie.json is empty.")
        os.replace(COWRIE_TMP, COWRIE_LOG)
    except Exception as exc:
        print(f"Failed to decompress synced logs: {exc}", file=sys.stderr)
        if os.path.exists(COWRIE_TMP):
            os.remove(COWRIE_TMP)
        sys.exit(1)
    finally:
        if os.path.exists(COWRIE_GZ_TMP):
            os.remove(COWRIE_GZ_TMP)

    try:
        subprocess.run([sys.executable, PARSE_SCRIPT], cwd=BASE_DIR, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        print(f"Log parsing failed: {err}", file=sys.stderr)
        sys.exit(exc.returncode or 1)

    tz_label = datetime.now().astimezone().tzname() or "IST"
    if "India" in tz_label:
        tz_label = "IST"
    ts_str = f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {tz_label}"
    with open(LAST_SYNCED_FILE, "w", encoding="utf-8") as f:
        f.write(ts_str + "\n")

    backup_logs_to_telegram(config, force=False)
    print(f"Sync completed at {ts_str}")


if __name__ == "__main__":
    main()
