#!/bin/sh
# Installerer eller opdaterer poolicy på en fælles intern Linux-maskine (Debian/Ubuntu med systemd).
#
#   sudo sh deploy/install.sh
#
# Kør igen for at opdatere koden. Data, opsætning og hemmeligheder bliver ikke rørt.
#
#   /opt/poolicy           koden (kun root kan ændre den)
#   /etc/poolicy           policy.json, poolicy.config.json, poolicy.env (hemmeligheder), tls/
#   /var/lib/poolicy       database og audit-log (kun brugeren poolicy)
#   /var/backups/poolicy   daglige kopier (kun brugeren poolicy)
set -eu

die() { echo "Fejl: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "kør med sudo"
SRC=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$SRC/poolicy/proxy.py" ] || die "kør scriptet fra poolicy-mappen ($SRC)"
PY=/usr/bin/python3
[ -x "$PY" ] || die "$PY findes ikke. Installér python3 (3.11 eller nyere)."
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "poolicy kræver Python 3.11 eller nyere ($($PY -V))"
command -v runuser >/dev/null || die "runuser mangler (util-linux)"
if ! "$PY" -c 'import cryptography' 2>/dev/null; then
    command -v apt-get >/dev/null || die "pakken cryptography til Python mangler (kryptering af databasen)"
    echo "Installerer python3-cryptography (kryptering af databasen)."
    apt-get install -y -q python3-cryptography >/dev/null \
        || die "kunne ikke installere python3-cryptography. Kør 'apt-get update' og prøv igen."
fi

ACTIVE=""
if [ -d /run/systemd/system ]; then
    for s in poolicy-mcp poolicy-dashboard poolicy-slack; do
        systemctl is-active --quiet "$s" && ACTIVE="$ACTIVE $s"
    done
fi

# Systembruger uden login
if ! id poolicy >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/poolicy --no-create-home --shell /usr/sbin/nologin poolicy
    echo "Oprettede systembrugeren poolicy."
fi

# Kode: ejet af root, ikke skrivbar for tjenesterne. Tests og red-team kommer ikke med.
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
install -m 644 -o root -g root "$SRC/policy.json" /opt/poolicy/policy.default.json

# Opsætning: kun hvis den ikke findes, så jeres ændringer bevares
install -d -m 750 -o root -g poolicy /etc/poolicy /etc/poolicy/tls
[ -f /etc/poolicy/policy.json ] || install -m 640 -o root -g poolicy "$SRC/policy.json" /etc/poolicy/policy.json
[ -f /etc/poolicy/poolicy.env ] || install -m 640 -o root -g poolicy "$SRC/deploy/poolicy.env.example" /etc/poolicy/poolicy.env
if [ ! -f /etc/poolicy/poolicy.config.json ]; then
    printf '{\n  "_kommentar": "Forbindelser. Se poolicy.config.example.json. Hemmeligheder står i poolicy.env."\n}\n' \
        > /etc/poolicy/poolicy.config.json
    chown root:poolicy /etc/poolicy/poolicy.config.json
    chmod 640 /etc/poolicy/poolicy.config.json
fi
install -m 644 -o root -g root "$SRC/poolicy.config.example.json" /opt/poolicy/poolicy.config.example.json

# Nøgle til kryptering af databasen. Står i poolicy.env, adskilt fra data og backupper.
NEWKEY=""
if ! grep -q '^POOLICY_DB_KEY=.' /etc/poolicy/poolicy.env; then
    KEY=$("$PY" -c 'import base64, secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())')
    {
        echo ""
        echo "# --- Kryptering af databasen ---"
        echo "# GEM EN KOPI AF NØGLEN uden for maskinen, fx i en password-manager."
        echo "# Uden den kan hverken databasen eller backupperne læses."
        echo "POOLICY_DB_KEY=$KEY"
    } >> /etc/poolicy/poolicy.env
    unset KEY
    NEWKEY=1
    echo "Lavede en nøgle til kryptering af databasen i /etc/poolicy/poolicy.env. Gem en kopi af den."
fi

# Data
install -d -m 700 -o poolicy -g poolicy /var/lib/poolicy /var/backups/poolicy
install -m 755 -o root -g root "$SRC/deploy/poolicy-admin" /usr/local/bin/poolicy-admin
if [ ! -f /var/lib/poolicy/poolicy.db ]; then
    /usr/local/bin/poolicy-admin init >/dev/null
    echo "Oprettede databasen /var/lib/poolicy/poolicy.db (krypteret)."
elif [ -n "$NEWKEY" ]; then
    # Eksisterende database fra før krypteringen: stop tjenesterne, kryptér, og start dem igen nedenfor.
    [ -n "$ACTIVE" ] && systemctl stop $ACTIVE
    /usr/local/bin/poolicy-admin encrypt-db
fi

# Tjenester
for f in "$SRC"/deploy/systemd/*; do
    install -m 644 -o root -g root "$f" /etc/systemd/system/
done
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    for s in $ACTIVE; do
        systemctl restart "$s"
        echo "Genstartede $s."
    done
fi

cat <<'MSG'

poolicy er installeret. Intet er startet automatisk første gang. Næste skridt:

  1. Rediger /etc/poolicy/poolicy.env: adresser, HTTPS-certifikat og hemmeligheder.
     Gem en kopi af POOLICY_DB_KEY uden for maskinen. Uden den kan backupperne ikke læses.
  2. Rediger /etc/poolicy/poolicy.config.json: hvilke systemer poolicy må nå.
  3. Opret brugere og mindst to, der kan godkende (store refusioner og bogføring kræver to):
       sudo poolicy-admin add-user anna
       sudo poolicy-admin grant-role anna approver
  4. Tjek opsætningen:   sudo poolicy-admin doctor
  5. Start:              sudo systemctl enable --now poolicy-mcp poolicy-dashboard poolicy-backup.timer
     (Slack, valgfrit:   sudo systemctl enable --now poolicy-slack)
MSG
