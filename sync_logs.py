from datetime import datetime
import gzip
import json
import os
import shutil
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
COWRIE_LOG = os.path.join(BASE_DIR, "cowrie.json")
COWRIE_GZ_TMP = os.path.join(BASE_DIR, "cowrie.json.gz.tmp")
COWRIE_TMP = os.path.join(BASE_DIR, "cowrie.json.tmp")
PARSE_SCRIPT = os.path.join(BASE_DIR, "parse_logs.py")
LAST_SYNCED_FILE = os.path.join(BASE_DIR, "last_synced.txt")


def main():
    if not os.path.exists(CONFIG_FILE):
        print(f"config.json not found at {CONFIG_FILE}", file=sys.stderr)
        sys.exit(1)

    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        config = json.load(f)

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

    print(f"Sync completed at {ts_str}")


if __name__ == "__main__":
    main()
