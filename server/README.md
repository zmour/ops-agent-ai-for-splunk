# Ops Agent AI Server (engine)

The investigation engine of **Ops Agent AI Investigator for Splunk** as a standalone service with a web interface.

- **Receives Splunk alerts** on `POST /api/alerts`, investigates them with the configured Splunk token and AI
  model, and sends the report to Teams, e-mail, Slack, Google Chat or a webhook. If the alert has a ServiceNow
  action, the investigation is added to it.
- **Web interface**: users sign in with their Splunk account (token or password) and only see the alerts their
  own Splunk account can read. Admin roles (`admin`, `sc_admin` by default) see everything and the **Settings** page.
- **Configurable**: Splunk URL and token, AI model (Splunk AI Toolkit, Anthropic, OpenAI-compatible including
  Azure OpenAI, Amazon Bedrock), destinations, proxy, limits.
- Python 3.9+ only: every library ships in `lib/`, no `pip install`.

## Start

Only `OPSAGENT_SPLUNK_URL` (Splunk management API, port 8089) is required. An administrator then signs in with
**their own Splunk token** and fills in the rest on **Settings**: server token, ingest token, model, destinations.
All variables are listed in `.env.example`; a value set by environment variable is locked on the Settings page.

| Platform | Commands |
|---|---|
| **Docker** | `cp .env.example .env` (set `OPSAGENT_SPLUNK_URL`), then `docker compose up -d` |
| **Linux** (RHEL, Amazon Linux, Ubuntu, Debian) | `sudo ./deploy/linux/install.sh`, edit `/etc/opsagent/opsagent.env`, `sudo systemctl restart opsagent` |
| **Windows Server** | elevated PowerShell: `.\deploy\windows\install.ps1`, edit `C:\ProgramData\OpsAgentAI\opsagent.env`, restart the `OpsAgentAI` task |
| **AWS EC2** | `deploy/aws/ec2-user-data.sh` as user data (package in S3) |
| **AWS ECS Fargate** | image in ECR, then `deploy/aws/ecs-task-definition.json` (secrets in Secrets Manager, data on EFS) behind an HTTPS ALB |
| **AWS EKS / Azure AKS / Kubernetes** | image in your registry, then `kubectl apply -f deploy/kubernetes/opsagent.yaml` |
| **Azure Container Apps** | `SPLUNK_URL=... SPLUNK_TOKEN=... INGEST_TOKEN=... ./deploy/azure/deploy-container-apps.sh` |

Docker image: `docker build -t ops-agent-ai-server .` from the package folder.

The interface listens on port 8080 over HTTP. In production put it behind an HTTPS load balancer or reverse
proxy, or set `OPSAGENT_TLS_CERT` and `OPSAGENT_TLS_KEY`.

## Connect Splunk

1. **Ingest token**: set a long random value (`openssl rand -hex 32`) on Settings or in `OPSAGENT_INGEST_TOKEN`.
2. **In the Splunk alert**, add one of these actions with the URL `https://<server>/api/alerts?token=<ingest token>`:
   - **Webhook** (Splunk's built-in action): the server runs the investigation and sends the report;
   - **Ops Agent AI → Webhook** (the add-on's action): the add-on investigates inside Splunk and the server shows the report.
3. **Splunk Cloud**: add the server URL to the webhook allow list (Server settings › Webhook allow list). The
   server must also reach the stack's port 8089: allow its egress IP with ACS (`search-api` feature).

## Splunk token of the server

The agent's searches use this token, so its roles limit what the agent can read:

- **Splunk AI Toolkit**: capability `apply_ai_commander_command`;
- **e-mail delivery**: the `sendemail` command must be allowed;
- **ServiceNow enrichment**: the commands of the Splunk Add-on for ServiceNow must be allowed.

## Data

In `OPSAGENT_DATA` (default `./data`, `/data` in the container):

- `config.json`, mode 600: settings and secrets entered in the interface;
- `reports/`: one JSON file per investigation.

Back up this folder, or mount it on a persistent volume (EFS, Azure Files, PVC). Run a single instance:
sessions and the investigation queue live in one process.

## Security

- **Incoming alerts**: refused without the ingest token (constant-time comparison).
- **Sessions**: `HttpOnly`, `SameSite=Strict` cookie, 8 hours, CSRF token on every form.
- **Passwords**: never stored; secrets are never shown again.
- **Visibility**: the list of readable alerts is read from Splunk with the user's own account, every 5 minutes.
