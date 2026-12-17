#!/usr/bin/env bash
# Install or upgrade the add-on on a Splunk Cloud Platform stack (Victoria Experience) with the ACS API:
# 1. AppInspect token from splunk.com credentials, 2. AppInspect validation (private_victoria),
# 3. ACS install with the stack's JWT token.
#
# Required environment (store them as masked, protected CI/CD variables, never in the repository):
#   SPLUNK_STACK          stack name, e.g. mycompany (for mycompany.splunkcloud.com)
#   ACS_TOKEN             Splunk Cloud JWT token of an sc_admin user (Settings > Tokens)
#   SPLUNKCOM_USERNAME    splunk.com account used for AppInspect
#   SPLUNKCOM_PASSWORD
# Optional: PACKAGE (default: the add-on package in dist/), ACS_URL (default https://admin.splunk.com)
set -euo pipefail
cd "$(dirname "$0")/.."
: "${SPLUNK_STACK:?}" "${ACS_TOKEN:?}" "${SPLUNKCOM_USERNAME:?}" "${SPLUNKCOM_PASSWORD:?}"
APP=TA-ops_agent_ai_for_splunk
PACKAGE=${PACKAGE:-dist/$APP-$(cat "$APP/VERSION").tgz}
ACS_URL=${ACS_URL:-https://admin.splunk.com}
[ -f "$PACKAGE" ] || { echo "Package not found: $PACKAGE (run scripts/build.sh)" >&2; exit 1; }
json() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }

echo "1/3 AppInspect login"
APPINSPECT_TOKEN=$(curl -sf -u "$SPLUNKCOM_USERNAME:$SPLUNKCOM_PASSWORD" \
  https://api.splunk.com/2.0/rest/login/splunk | json "['data']['token']")

echo "2/3 AppInspect validation of $PACKAGE"
REQUEST_ID=$(curl -sf -X POST https://appinspect.splunk.com/v1/app/validate \
  -H "Authorization: Bearer $APPINSPECT_TOKEN" \
  -F "app_package=@$PACKAGE" -F "included_tags=private_victoria" | json "['request_id']")
for _ in $(seq 1 60); do
  STATUS=$(curl -sf "https://appinspect.splunk.com/v1/app/validate/status/$REQUEST_ID" \
    -H "Authorization: Bearer $APPINSPECT_TOKEN")
  STATE=$(echo "$STATUS" | json "['status']")
  [ "$STATE" = "SUCCESS" ] && break
  [ "$STATE" = "FAILURE" ] && { echo "$STATUS" >&2; exit 1; }
  sleep 10
done
[ "$STATE" = "SUCCESS" ] || { echo "AppInspect did not finish in 10 minutes" >&2; exit 1; }
echo "$STATUS" | python3 -c "
import json,sys; i=json.load(sys.stdin)['info']; print('AppInspect:', i)
sys.exit(1 if i.get('failure') or i.get('error') else 0)"

echo "3/3 ACS install on $SPLUNK_STACK"
RESPONSE=$(curl -s -w '\n%{http_code}' -X POST "$ACS_URL/$SPLUNK_STACK/adminconfig/v2/apps/victoria" \
  -H "X-Splunk-Authorization: $APPINSPECT_TOKEN" \
  -H "Authorization: Bearer $ACS_TOKEN" \
  -H "ACS-Legal-Ack: Y" \
  --data-binary "@$PACKAGE")
CODE=$(echo "$RESPONSE" | tail -1)
echo "$RESPONSE" | sed '$d'
[ "$CODE" -lt 300 ] || { echo "ACS install failed (HTTP $CODE)" >&2; exit 1; }
echo "Installed $PACKAGE on $SPLUNK_STACK"
