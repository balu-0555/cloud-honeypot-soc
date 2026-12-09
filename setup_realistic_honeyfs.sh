#!/usr/bin/env bash
# ==============================================================================
# Cowrie Deception & Honeyfs Upgrade Script (fin-api-gw01)
# ==============================================================================
# Usage (on AWS EC2 as the `cowrie` user inside ~/my-honeypot):
#   cd ~/my-honeypot
#   chmod +x setup_realistic_honeyfs.sh
#   ./setup_realistic_honeyfs.sh
#
# This script is idempotent: it can be safely re-run at any time.
# ==============================================================================

set -euo pipefail

HONEYPOT_DIR="${HONEYPOT_DIR:-$HOME/my-honeypot}"
cd "$HONEYPOT_DIR"

HONEYFS="$HONEYPOT_DIR/honeyfs"
CFG_FILE="$HONEYPOT_DIR/etc/cowrie.cfg"

echo "[1/5] Updating Cowrie server identity to fin-api-gw01..."

mkdir -p "$HONEYFS/etc"
echo "fin-api-gw01" > "$HONEYFS/etc/hostname"

# Update honeyfs/etc/hosts cleanly
if [ -f "$HONEYFS/etc/hosts" ]; then
    grep -v '^127\.0\.1\.1' "$HONEYFS/etc/hosts" > "$HONEYFS/etc/hosts.tmp" || true
    mv "$HONEYFS/etc/hosts.tmp" "$HONEYFS/etc/hosts"
else
    cat <<'EOF' > "$HONEYFS/etc/hosts"
127.0.0.1 localhost
EOF
fi
echo "127.0.1.1 fin-api-gw01" >> "$HONEYFS/etc/hosts"

# Update etc/cowrie.cfg hostname
if [ -f "$CFG_FILE" ]; then
    if grep -qE '^[#[:space:]]*hostname[[:space:]]*=' "$CFG_FILE"; then
        sed -i -E 's/^[#[:space:]]*hostname[[:space:]]*=.*/hostname = fin-api-gw01/' "$CFG_FILE"
    else
        printf '\n[honeypot]\nhostname = fin-api-gw01\n' >> "$CFG_FILE"
    fi
else
    echo "[WARN] $CFG_FILE not found; skipping cowrie.cfg hostname update."
fi

echo "[2/5] Scrubbing telltale placeholder files and populating user dotfiles..."

for target_dir in "$HONEYFS/var/www" "$HONEYFS/var/backups" "$HONEYFS/opt" "$HONEYFS/home"; do
    if [ -d "$target_dir" ]; then
        # Remove empty placeholder files
        find "$target_dir" -type f -empty -delete
        # Remove files with telltale filenames
        find "$target_dir" -type f \( -iname "*fake*" -o -iname "*dummy*" -o -iname "*honeypot*" -o -iname "*test_key*" \) -delete
        # Remove files whose contents contain telltale words
        while IFS= read -r -d '' fpath; do
            if grep -qiE '\b(fake|dummy|honeypot|test_key)\b' "$fpath" 2>/dev/null; then
                rm -f "$fpath"
            fi
        done < <(find "$target_dir" -type f -print0)
    fi
done

# Ensure realistic Linux dotfiles exist in /home/deploy, /home/ubuntu, /home/admin
for user_home in "$HONEYFS/home/deploy" "$HONEYFS/home/ubuntu" "$HONEYFS/home/admin"; do
    mkdir -p "$user_home"
    if [ ! -f "$user_home/.bashrc" ]; then
        cat <<'EOF' > "$user_home/.bashrc"
# ~/.bashrc: executed by bash(1) for non-login shells.
case $- in
    *i*) ;;
      *) return;;
esac
HISTCONTROL=ignoreboth
HISTSIZE=1000
HISTFILESIZE=2000
export PATH="$HOME/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
alias ll='ls -alF'
alias la='ls -A'
EOF
    fi
    if [ ! -f "$user_home/.profile" ]; then
        cat <<'EOF' > "$user_home/.profile"
# ~/.profile: executed by the command interpreter for login shells.
if [ -n "$BASH_VERSION" ]; then
    if [ -f "$HOME/.bashrc" ]; then
        . "$HOME/.bashrc"
    fi
fi
EOF
    fi
done

echo "[3/5] Creating 3 locked decoy files..."

mkdir -p "$HONEYFS/var/backups" "$HONEYFS/opt/deploy" "$HONEYFS/home/deploy/.secrets" "$HONEYFS/root"

# Locked File 1: OpenSSL AES-256-CBC encrypted memo
TMP_MEMO="$(mktemp)"
cat <<'EOF' > "$TMP_MEMO"
URGENT INTERNAL MEMO - SYDNEY OFFICE (LEVEL 3)
From: Dave (Accounting)
Subject: 3rd Floor Fridge Incident

Whoever keeps taking my labeled chicken pesto pasta from the 3rd-floor fridge:
this is the third time this quarter. Security is reviewing badge logs if it
happens again before Friday. Please leave my lunch alone.

REF_ID: dave_wants_his_tupperware_back
EOF
openssl enc -aes-256-cbc -pbkdf2 -salt -pass pass:SydBackup2026! -in "$TMP_MEMO" -out "$HONEYFS/var/backups/q4_finance_export.enc"
rm -f "$TMP_MEMO"

# Locked File 2: Base64-encoded IT sticky note
printf 'Reminder: stop leaving credentials in /opt/deploy, the new intern keeps deleting the staging database. Ticket #404-COFFEE.\n' \
    | base64 > "$HONEYFS/opt/deploy/aws_root_backup.b64"

# Locked File 3: Password-protected ZIP archive
TMP_SQL_DIR="$(mktemp -d)"
cat <<'EOF' > "$TMP_SQL_DIR/prod_dump.sql"
--
-- PostgreSQL database dump
-- Dumped from database version 15.4
-- Dumped by pg_dump version 15.4
--

SET statement_timeout = 0;
SET client_encoding = 'UTF8';

CREATE TABLE IF NOT EXISTS public.system_alerts (
    id integer NOT NULL,
    service character varying(64),
    severity character varying(16),
    message text,
    created_at timestamp without time zone DEFAULT now()
);

INSERT INTO public.system_alerts (id, service, severity, message) VALUES
(1041, 'office-print-srv-03', 'CRITICAL', 'ERR_PRINTER_FLOOR3_OUT_OF_CYAN: Cannot print Q4 invoices in grayscale because cyan cartridge is empty.'),
(1042, 'office-print-srv-03', 'WARN', 'Facilities notified; replacement cyan toner ETA Tuesday.');
EOF

rm -f "$HONEYFS/home/deploy/.secrets/db_prod_dump.zip"
if command -v zip >/dev/null 2>&1; then
    (cd "$TMP_SQL_DIR" && zip -q -P deploy_ro_99 "$HONEYFS/home/deploy/.secrets/db_prod_dump.zip" prod_dump.sql)
elif python3 -c "import pyzipper" 2>/dev/null; then
    python3 - "$TMP_SQL_DIR/prod_dump.sql" "$HONEYFS/home/deploy/.secrets/db_prod_dump.zip" <<'PYEOF'
import sys, pyzipper
src, dst = sys.argv[1], sys.argv[2]
with pyzipper.AESZipFile(dst, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
    zf.setpassword(b"deploy_ro_99")
    zf.write(src, arcname="prod_dump.sql")
PYEOF
else
    echo "[ERROR] Neither 'zip' nor 'pyzipper' is installed. Install 'zip' (sudo apt install -y zip) and re-run."
    rm -rf "$TMP_SQL_DIR"
    exit 1
fi
rm -rf "$TMP_SQL_DIR"

echo "[4/5] Planting realistic breadcrumb script and shell history..."

cat <<'EOF' > "$HONEYFS/opt/deploy/sync_backups.sh"
#!/usr/bin/env bash
# Nightly encrypted backup sync for fin-api-gw01
set -euo pipefail

BACKUP_ARCHIVE="/var/backups/q4_finance_export.enc"
# temp pass: SydBackup2026! - rotate before Q1 audit

DB_ZIP="/home/deploy/.secrets/db_prod_dump.zip"
# archive key: deploy_ro_99

S3_BUCKET="s3://fin-api-gw01-internal-backups/nightly/"

echo "[$(date -Is)] Verifying local backup archives..."
ls -lh "$BACKUP_ARCHIVE" "$DB_ZIP"
echo "[$(date -Is)] Sync complete."
EOF
chmod +x "$HONEYFS/opt/deploy/sync_backups.sh"

cat <<'EOF' > "$HONEYFS/home/deploy/.bash_history"
sudo systemctl status nginx
tail -n 20 /var/log/syslog
cat /opt/deploy/sync_backups.sh
ls -la /var/backups/
ls -la /home/deploy/.secrets/
df -h
exit
EOF

cat <<'EOF' > "$HONEYFS/root/.bash_history"
systemctl status nginx
journalctl -u postgresql -n 30 --no-pager
cat /opt/deploy/sync_backups.sh
ls -la /var/backups/
top -b -n 1 | head -n 15
exit
EOF

echo "[5/5] Rebuilding Cowrie filesystem & restarting service..."

if [ -f "$HONEYPOT_DIR/cowrie-env/bin/activate" ]; then
    # shellcheck disable=SC1091
    source "$HONEYPOT_DIR/cowrie-env/bin/activate"
fi

CREATEFS_BIN="$(command -v createfs || true)"
if [ -z "$CREATEFS_BIN" ] && [ -x "$HONEYPOT_DIR/bin/createfs" ]; then
    CREATEFS_BIN="$HONEYPOT_DIR/bin/createfs"
fi

COWRIE_BIN="$(command -v cowrie || true)"
if [ -z "$COWRIE_BIN" ] && [ -x "$HONEYPOT_DIR/bin/cowrie" ]; then
    COWRIE_BIN="$HONEYPOT_DIR/bin/cowrie"
fi

if [ -n "$CREATEFS_BIN" ]; then
    mkdir -p "$HONEYPOT_DIR/share/cowrie"
    if [ -f "$HONEYPOT_DIR/share/cowrie/fs.pickle" ]; then
        cp -f "$HONEYPOT_DIR/share/cowrie/fs.pickle" "$HONEYPOT_DIR/share/cowrie/fs.pickle.bak"
    fi
    "$CREATEFS_BIN" -l "$HONEYFS" -o "$HONEYPOT_DIR/share/cowrie/fs.pickle"
else
    echo "[WARN] createfs not found; skipping fs.pickle rebuild."
fi

if [ -n "$COWRIE_BIN" ]; then
    "$COWRIE_BIN" restart
    "$COWRIE_BIN" status
else
    echo "[ERROR] cowrie binary not found."
    exit 1
fi

echo "Done! fin-api-gw01 honeyfs and locked decoy files are active."
