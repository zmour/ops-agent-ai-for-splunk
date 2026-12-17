#!/usr/bin/env bash
# Install the Ops Agent AI server as a systemd service (RHEL, Amazon Linux, Ubuntu, Debian...).
# Run from the unpacked server package: sudo ./deploy/linux/install.sh
# Needs Python 3.9+ only: every library ships in lib/.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)." >&2; exit 1; }
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
DEST=/opt/opsagent
PY=$(command -v python3 || true)
[ -n "$PY" ] || { echo "python3 not found (install Python 3.9 or later)." >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || { echo "Python 3.9+ required." >&2; exit 1; }

id opsagent >/dev/null 2>&1 || useradd --system --home-dir /var/lib/opsagent --shell /sbin/nologin opsagent
mkdir -p "$DEST" /var/lib/opsagent /etc/opsagent
cp -r "$SRC/server" "$SRC/lib" "$DEST/"
chown -R opsagent: /var/lib/opsagent
if [ ! -f /etc/opsagent/opsagent.env ]; then
  cp "$SRC/deploy/env.example" /etc/opsagent/opsagent.env
  echo "Edit /etc/opsagent/opsagent.env (at least OPSAGENT_SPLUNK_URL), then: systemctl restart opsagent"
fi
chmod 600 /etc/opsagent/opsagent.env
sed "s#@PYTHON@#$PY#" "$SRC/deploy/linux/opsagent.service" > /etc/systemd/system/opsagent.service
systemctl daemon-reload
systemctl enable --now opsagent
systemctl --no-pager status opsagent | head -5
echo "Ops Agent AI: http://$(hostname -f 2>/dev/null || hostname):8080"
