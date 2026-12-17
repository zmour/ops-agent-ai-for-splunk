#!/usr/bin/env bash
# Package the add-on the way Splunk Cloud expects it: dist/TA-ops_agent_ai_for_splunk-<version>.tgz
set -euo pipefail
cd "$(dirname "$0")/.."
APP=TA-ops_agent_ai_for_splunk
VERSION=$(cat "$APP/VERSION")
mkdir -p dist
find "$APP" -name __pycache__ -prune -exec rm -rf {} +
find "$APP" -name '*.pyc' -delete
COPYFILE_DISABLE=1 tar --owner=0 --group=0 --format=gnu -czf "dist/$APP-$VERSION.tgz" "$APP"
# Both icon folders must ship (Splunk Cloud vetting).
tar -tzf "dist/$APP-$VERSION.tgz" | grep "$APP/static/appIcon.png" > /dev/null
tar -tzf "dist/$APP-$VERSION.tgz" | grep "$APP/appserver/static/appIcon.png" > /dev/null
echo "dist/$APP-$VERSION.tgz"
