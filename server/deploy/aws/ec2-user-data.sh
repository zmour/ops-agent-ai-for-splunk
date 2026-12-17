#!/bin/bash
# EC2 user data (Amazon Linux 2023): installs the Ops Agent AI server at first boot.
# Put the server package in S3 first, give the instance role s3:GetObject on it, and set the values below.
set -euo pipefail
PACKAGE_S3=s3://YOUR-BUCKET/ops-agent-ai-server-VERSION.tar.gz
SPLUNK_URL=https://your-stack.splunkcloud.com:8089

dnf install -y python3 tar gzip
cd /tmp && aws s3 cp "$PACKAGE_S3" server.tar.gz && tar -xzf server.tar.gz
cd ops-agent-ai-server-* && ./deploy/linux/install.sh
sed -i "s#^OPSAGENT_SPLUNK_URL=.*#OPSAGENT_SPLUNK_URL=$SPLUNK_URL#" /etc/opsagent/opsagent.env
systemctl restart opsagent
