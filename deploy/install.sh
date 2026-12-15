#!/bin/sh
# Installs or updates poolicy on a shared internal Linux machine (Debian/Ubuntu with systemd).
#
#   sudo sh deploy/install.sh
#
# Run again to update the code. Data, setup and secrets are not touched.
#
#   /opt/poolicy           the code (only root can change it)
#   /etc/poolicy           policy.json, poolicy.config.json, poolicy.env (secrets), tls/
#   /var/lib/poolicy       database and audit log (only the poolicy user)
#   /var/backups/poolicy   daily copies (only the poolicy user)
set -eu

die() { echo "Error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run with sudo"
SRC=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$SRC/poolicy/proxy.py" ] || die "run the script from the poolicy folder ($SRC)"
PY=/usr/bin/python3
[ -x "$PY" ] || die "$PY does not exist. Install python3 (3.11 or newer)."
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "poolicy needs Python 3.11 or newer ($($PY -V))"
command -v runuser >/dev/null || die "runuser is missing (util-linux)"
if ! "$PY" -c 'import cryptography' 2>/dev/null; then
    command -v apt-get >/dev/null || die "the Python package cryptography is missing (database encryption)"
    echo "Installing python3-cryptography (database encryption)."
    apt-get install -y -q python3-cryptography >/dev/null \
        || die "could not install python3-cryptography. Run 'apt-get update' and try again."
fi

ACTIVE=""
if [ -d /run/systemd/system ]; then
    for s in poolicy-mcp poolicy-dashboard poolicy-slack; do
        systemctl is-active --quiet "$s" && ACTIVE="$ACTIVE $s"
    done
fi

# System user without login
if ! id poolicy >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/poolicy --no-create-home --shell /usr/sbin/nologin poolicy
    echo "Created the system user poolicy."
fi

# Code: owned by root, not writable by the services. Tests and red-team files are not included.
install -d -m 755 -o root -g root /opt/poolicy
rm -rf /opt/poolicy/poolicy.new
cp -R "$SRC/poolicy" /opt/poolicy/poolicy.new
rm -f /opt/poolicy/poolicy.new/testing.py
find /opt/poolicy/poolicy.new -name __pycache__ -type d -prune -exec rm -rf {} +
"$PY" -m compileall -q /opt/poolicy/poolicy.new >/dev/null
chown -R root:root /opt/poolicy/poolicy.new
chmod -R u=rwX,go=rX /opt/poolicy/poolicy.new
rm -rf /opt/poolicy/poolicy.old
[ -d /opt/poolicy/poolicy ] && mv /opt/poolicy/poolicy /opt/poolicy/poolicy.old
mv /opt/poolicy/poolicy.new /opt/poolicy/poolicy
rm -rf /opt/poolicy/poolicy.old
install -m 644 -o root -g root "$SRC/poolicy/policy.json" /opt/poolicy/policy.default.json

# Setup: only if it does not exist, so your changes are kept
install -d -m 750 -o root -g poolicy /etc/poolicy /etc/poolicy/tls
[ -f /etc/poolicy/policy.json ] || install -m 640 -o root -g poolicy "$SRC/poolicy/policy.json" /etc/poolicy/policy.json
[ -f /etc/poolicy/poolicy.env ] || install -m 640 -o root -g poolicy "$SRC/deploy/poolicy.env.example" /etc/poolicy/poolicy.env
if [ ! -f /etc/poolicy/poolicy.config.json ]; then
    printf '{\n  "_comment": "Connectors. See poolicy.config.example.json. Secrets go in poolicy.env."\n}\n' \
        > /etc/poolicy/poolicy.config.json
    chown root:poolicy /etc/poolicy/poolicy.config.json
    chmod 640 /etc/poolicy/poolicy.config.json
fi
install -m 644 -o root -g root "$SRC/poolicy.config.example.json" /opt/poolicy/poolicy.config.example.json

# Key for database encryption. Kept in poolicy.env, apart from data and backups.
NEWKEY=""
if ! grep -q '^POOLICY_DB_KEY=.' /etc/poolicy/poolicy.env; then
    KEY=$("$PY" -c 'import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())')
    {
        echo ""
        echo "# --- Database encryption ---"
        echo "# KEEP A COPY OF THE KEY off the machine, e.g. in a password manager."
        echo "# Without it neither the database nor the backups can be read."
        echo "POOLICY_DB_KEY=$KEY"
    } >> /etc/poolicy/poolicy.env
    unset KEY
    NEWKEY=1
    echo "Made a database encryption key in /etc/poolicy/poolicy.env. Keep a copy of it."
fi

# Data
install -d -m 700 -o poolicy -g poolicy /var/lib/poolicy /var/backups/poolicy
install -m 755 -o root -g root "$SRC/deploy/poolicy-admin" /usr/local/bin/poolicy-admin
if [ ! -f /var/lib/poolicy/poolicy.db ]; then
    /usr/local/bin/poolicy-admin init >/dev/null
    echo "Created the database /var/lib/poolicy/poolicy.db (encrypted)."
elif [ -n "$NEWKEY" ]; then
    # Existing database from before encryption: stop the services, encrypt, and start them again below.
    [ -n "$ACTIVE" ] && systemctl stop $ACTIVE
    /usr/local/bin/poolicy-admin encrypt-db
fi

# Services
for f in "$SRC"/deploy/systemd/*; do
    install -m 644 -o root -g root "$f" /etc/systemd/system/
done
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    for s in $ACTIVE; do
        systemctl restart "$s"
        echo "Restarted $s."
    done
fi

cat <<'MSG'

poolicy is installed. Nothing is started automatically the first time. Next steps:

  1. Edit /etc/poolicy/poolicy.env: addresses, HTTPS certificate and secrets.
     Keep a copy of POOLICY_DB_KEY off the machine. Without it the backups cannot be read.
  2. Edit /etc/poolicy/poolicy.config.json: which systems poolicy may reach.
  3. Create users, and at least two who can approve (large refunds and bookings need two):
       sudo poolicy-admin add-user anna
       sudo poolicy-admin grant-role anna approver
  4. Check the setup:    sudo poolicy-admin doctor
  5. Start:              sudo systemctl enable --now poolicy-mcp poolicy-dashboard poolicy-backup.timer
     (Slack, optional:   sudo systemctl enable --now poolicy-slack)
MSG
