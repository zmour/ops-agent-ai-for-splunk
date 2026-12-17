#!/usr/bin/env bash
# Deploy the Ops Agent AI server on Azure Container Apps (Azure CLI, logged in with az login).
# Builds the image in Azure Container Registry from the server package folder, then creates the app.
# Usage, from the unpacked server package:
#   SPLUNK_URL=https://stack.splunkcloud.com:8089 SPLUNK_TOKEN=... INGEST_TOKEN=... ./deploy/azure/deploy-container-apps.sh
set -euo pipefail
RG=${RG:-rg-opsagent}
LOCATION=${LOCATION:-francecentral}
ACR=${ACR:-opsagent$RANDOM}
ENVNAME=${ENVNAME:-opsagent-env}
APP=${APP:-opsagent}
: "${SPLUNK_URL:?set SPLUNK_URL}" "${SPLUNK_TOKEN:?set SPLUNK_TOKEN}" "${INGEST_TOKEN:?set INGEST_TOKEN}"

cd "$(dirname "$0")/../.."
az group create -n "$RG" -l "$LOCATION" -o none
az acr create -g "$RG" -n "$ACR" --sku Basic --admin-enabled true -o none
az acr build -r "$ACR" -t ops-agent-ai-server:latest . -o none
az containerapp env create -g "$RG" -n "$ENVNAME" -l "$LOCATION" -o none
az containerapp create -g "$RG" -n "$APP" --environment "$ENVNAME" \
  --image "$ACR.azurecr.io/ops-agent-ai-server:latest" --registry-server "$ACR.azurecr.io" \
  --target-port 8080 --ingress external --min-replicas 1 --max-replicas 1 \
  --secrets splunk-token="$SPLUNK_TOKEN" ingest-token="$INGEST_TOKEN" \
  --env-vars OPSAGENT_SPLUNK_URL="$SPLUNK_URL" OPSAGENT_SPLUNK_TOKEN=secretref:splunk-token \
             OPSAGENT_INGEST_TOKEN=secretref:ingest-token OPSAGENT_LANGUAGE=fr -o none
# shortcut: reports live in the container's /data, lost on redeploy; mount an Azure Files share there to keep them.
FQDN=$(az containerapp show -g "$RG" -n "$APP" --query properties.configuration.ingress.fqdn -o tsv)
echo "Ops Agent AI: https://$FQDN   Splunk webhook: https://$FQDN/api/alerts?token=<INGEST_TOKEN>"
