#!/usr/bin/env bash
# Server package: dist/ops-agent-ai-server-<version>.tar.gz and .zip (same content, one folder).
set -euo pipefail
cd "$(dirname "$0")/.."
APP=TA-ops_agent_ai_for_splunk
VERSION=$(cat "$APP/VERSION")
NAME=ops-agent-ai-server-$VERSION
OUT=dist/$NAME
rm -rf "$OUT" && mkdir -p "$OUT/server" "$OUT/lib"
cp server/opsagent_server.py "$APP/bin/opsagent_ai_core.py" "$APP/VERSION" "$OUT/server/"
# Only what the engine imports: requests and its dependencies, splunklib, PySocks.
for lib in requests urllib3 idna charset_normalizer certifi splunklib socks.py sockshandler.py; do
  cp -r "$APP/lib/$lib" "$OUT/lib/"
done
cp server/Dockerfile server/README.md "$OUT/"
cp server/deploy/docker-compose.yml "$OUT/"
cp server/deploy/env.example "$OUT/.env.example"
mkdir -p "$OUT/deploy" && cp server/deploy/env.example "$OUT/deploy/"
cp -r server/deploy/linux server/deploy/windows server/deploy/kubernetes server/deploy/aws server/deploy/azure "$OUT/deploy/"
chmod +x "$OUT"/deploy/linux/install.sh "$OUT"/deploy/aws/*.sh "$OUT"/deploy/azure/*.sh
find "$OUT" -name __pycache__ -prune -exec rm -rf {} +
(cd dist && tar --owner=0 --group=0 -czf "$NAME.tar.gz" "$NAME" && rm -f "$NAME.zip" && zip -qr "$NAME.zip" "$NAME")
# The package must start on its own: import check with only its own lib/.
python3 -I -c "import sys; sys.path[:0]=['$OUT/server']; sys.argv=['x']; import opsagent_server" >/dev/null
echo "dist/$NAME.tar.gz dist/$NAME.zip"
