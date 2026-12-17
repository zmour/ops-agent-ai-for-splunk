# Splunk add-on: Ops Agent AI Investigator for Splunk

`TA-ops_agent_ai_for_splunk` adds alert actions that investigate the alert with AI and send the report to
Microsoft Teams, e-mail, Slack, Google Chat or a webhook. It runs inside Splunk (Splunk Cloud Platform and
Splunk Enterprise); no external server is needed. Full reference: [`README.txt`](../TA-ops_agent_ai_for_splunk/README.txt).

## Install

| Where | How |
|---|---|
| Splunk Cloud Platform | Apps › Find More Apps (Splunkbase), or Apps › Install app from file, or the GitLab CI job `deploy-splunk-cloud` (ACS API, see [deploy-gitlab.md](deploy-gitlab.md)) |
| Splunk Enterprise | Apps › Install app from file, or extract the package in `$SPLUNK_HOME/etc/apps` on the search heads (deployer for a search head cluster) and restart |

Nothing to configure afterwards: the Splunk AI Toolkit default model is used, and Splunk Observability is
detected through the Splunk Infrastructure Monitoring Add-on when it is installed.

## Requirements

| Item | Needed for |
|---|---|
| Splunk AI Toolkit with a default model (Connection Management) | the default AI model. Reasoning models need Max Tokens of 8000 or more |
| Capability `apply_ai_commander_command` for alert owners | running the Toolkit's `ai` command |
| Capability `list_storage_passwords` for alert owners | only when a model key is stored in the add-on |
| Splunk Infrastructure Monitoring Add-on (optional) | Observability metrics and detectors in the investigation |
| Splunk Add-on for ServiceNow (optional) | adding the investigation to ServiceNow incidents or events |

## Add it to an alert

Edit the alert › Trigger Actions › Add Actions, then one or more of:

| Action | Field |
|---|---|
| Ops Agent AI → Microsoft Teams | Teams Workflows webhook URL of the channel |
| Ops Agent AI → E-mail | To, Cc, subject prefix (sent with Splunk's own e-mail settings) |
| Ops Agent AI → Slack | Slack incoming webhook URL |
| Ops Agent AI → Google Chat | Space webhook URL |
| Ops Agent AI → Webhook | HTTPS URL that receives the report as JSON |

Several Ops Agent AI actions on one alert share one investigation. Webhook URLs are stored with the alert,
like Splunk's own Webhook action.

## ServiceNow

When the alert also has an action of the Splunk Add-on for ServiceNow, the investigation goes there too,
with no setting:

| Alert action | What the add-on does |
|---|---|
| ServiceNow Incident Integration (`snow_incident`) | adds the report to the comments of the same incident (`snowincidentstream`, same account and `correlation_id`). The alert must set a `correlation_id` |
| ServiceNow Event Integration (`snow_event`) | sends the same event again (same node, type, resource, severity) with the report appended to its description (`snoweventstream`); Event Management groups it on the existing alert. 10 events at most per run |

To get the report into incidents created by Event Management, ask the ServiceNow team for a rule that copies
the description of new events containing `[Ops Agent AI]` into the incident's work notes.

## Optional settings (Configuration page)

| Tab | Content |
|---|---|
| AI Models | Anthropic, Amazon Bedrock, OpenAI-compatible (Azure OpenAI, OpenAI, vLLM, Ollama) or a named Splunk AI Toolkit connection. Keys are stored encrypted |
| Observability | Observability access token for APM, traces and incidents; the realm is detected |
| Add-on Settings | default model, generic service account and allowed roles, report index, language, limits |
| Proxy | HTTP, HTTPS or SOCKS proxy used by every outgoing call |
| Logging | log level |

## Check that it works

```spl
index=main sourcetype=opsagent:investigation | table _time alert_name findings.confidence findings.summary servicenow.status
index=main sourcetype=opsagent:delivery            ``` delivery and configuration errors ```
```

On Splunk Cloud the add-on's own log file is not searchable: errors are written to the report index instead.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "AI investigation unavailable: Splunk AI Toolkit returned no answer" | no default model in the Toolkit, or the alert owner lacks `apply_ai_commander_command` |
| "Not enough max completion tokens" | raise Max Tokens of the Toolkit connection to 8000 or more |
| ServiceNow `skipped` in the report | the alert's ServiceNow action has no `correlation_id` (incident) or no node/type/resource/severity (event) |
| Nothing arrives in Teams | check `sourcetype=opsagent:delivery`; the Workflows URL must be the full URL with its `sig` parameter |
| Investigations stop after a few alerts | the hourly limit (Add-on Settings › Max investigations per hour) is reached |
