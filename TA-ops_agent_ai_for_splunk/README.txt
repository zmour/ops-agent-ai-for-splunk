Ops Agent AI Investigator for Splunk
====================================

AI root-cause investigation as Splunk alert actions, for Splunk Enterprise and Splunk Cloud Platform.
When an alert fires, the add-on investigates it with read-only Splunk searches and Splunk Observability
Cloud, then sends the report (root cause, confidence, evidence, recommended actions) to Microsoft Teams,
e-mail, a webhook, Slack or Google Chat. No external server, no extra console.

Why this add-on
- Splunk Enterprise and Splunk Cloud Platform: the same package, Python 3.9 / 3.13, no compiled binaries.
- Logs and Observability in one investigation: Splunk indexes plus O11y metrics, detector alerts,
  APM topology and traces.
- Delivered where on-call works: one alert action per channel, users only fill in where the report goes.
- Identity by role: searches run as the alert owner, or as a generic service account for the roles the
  administrator allows.
- Bring your own model: Splunk AI Toolkit default model, Anthropic, Amazon Bedrock (API key), or any
  OpenAI-compatible endpoint (Azure OpenAI, OpenAI, LM Studio, Ollama, vLLM).

How it relates to Splunk Agent Launchpad
Splunk Agent Launchpad (Splunk AI Toolkit, Splunk Cloud Platform) builds custom agents triggered by alerts.
Use this add-on when you need Splunk Enterprise support, Splunk Observability Cloud in the investigation,
or reports pushed to Teams, e-mail, webhooks, Slack or Google Chat from a standard alert action.

Alert actions (users only fill in where the report goes)
- Ops Agent AI -> Microsoft Teams (Workflows webhook URL)
- Ops Agent AI -> E-mail (sent with Splunk's own e-mail settings)
- Ops Agent AI -> Webhook (JSON POST)
- Ops Agent AI -> Slack
- Ops Agent AI -> Google Chat
Several Ops Agent AI actions on one alert share a single investigation.
If the alert also opens a ServiceNow incident or sends a ServiceNow event (Splunk Add-on for ServiceNow),
the investigation is added to it.

How an investigation works
1. Pre-checks run by code, in parallel, before the AI starts (about 20 to 60 seconds):
   - review of the alert's own SPL (time modifiers without a unit such as earliest=-24, raw index=*,
     lookup dependencies): a wrong alert search is the first thing reported;
   - the alert search re-run as of yesterday and a week ago (skipped if it writes or acts);
   - last event and volume over 7 days, and now-versus-yesterday volume of the hosts, indexes and sourcetypes named in
     the alert results;
   - configuration changes of the last 24 hours (_configtracker);
   - Splunk Observability, when available: CPU, memory and disk of the alert hosts, the metrics those hosts
     report, APM errors and p99 latency of the alert services, and recent detector alerts.
2. The AI reads these results (refs E1, E2...), tests 2 to 4 hypotheses with a few more searches, and
   concludes. Searches are checked by Splunk's parser before they run; ISO dates are converted.
3. Confidence is computed from the evidence actually verified, not taken from the model: at most 25 % with
   no verified evidence, 60 % with one kind of signal, 90 % with two independent kinds (logs, metrics,
   configuration). Every piece of evidence cites its ref; the report says Verified or Not verified.

Works after installation, nothing to enter
- AI model: with no model in the add-on, the Splunk AI Toolkit default model (Connection Management) is
  used through its `ai` command. Alert owners need the apply_ai_commander_command capability. For an AI
  Toolkit model in the add-on, enter a connection name, its model name, Provider:model, or 'default'.
  Reasoning models (GPT-OSS...) need Max Tokens of 8000 or more in the AI Toolkit connection.
- Splunk Observability: the Splunk Infrastructure Monitoring Add-on is detected by its `sim` command and
  used with its own token. Other Observability-related apps and their indexes are detected too.
- Data: event indexes, sourcetypes and metric indexes are discovered at each investigation, within what
  the identity is allowed to search.

Optional administrator settings (Configuration page)
1. AI Models: Anthropic, Amazon Bedrock, OpenAI-compatible or Splunk AI Toolkit. Keys are stored encrypted.
2. Observability: O11y access token (read-only) for APM, traces and incidents; the realm is detected.
3. Add-on Settings: default model, generic service account and allowed roles, report index, language
   (English, French) and limits (steps, duration, investigations per hour, search window).
4. Proxy and Logging, used by every outgoing call.

Security
- Read-only: SPL commands that write, act or read secrets (collect, outputlookup, sendemail, delete, rest,
  map, script, dbxquery, ai...) are refused for the AI.
- Data returned by searches is treated as untrusted; the AI never executes remediation, it only recommends.
- Secrets are stored encrypted in Splunk. Webhook URLs entered in an alert are stored with the alert,
  like Splunk's own Webhook and Slack actions.
- Alert owners need list_storage_passwords to read an encrypted model key configured in the add-on.
- If the investigation fails (model unreachable, hourly cap), the alert is still delivered with the reason.

Reports are also written to the report index (default main), sourcetype opsagent:investigation.
The alert action timeout is 10 minutes; an investigation, pre-checks included, stops after 300 seconds
by default.

Release notes
1.0.2
- First Splunkbase release.
- Alert actions: Ops Agent AI -> Microsoft Teams, E-mail, Slack, Google Chat, Webhook. One investigation per
  alert run, shared by all its channels.
- Works with no configuration: Splunk AI Toolkit default model, Splunk Observability detected through the
  Splunk Infrastructure Monitoring Add-on. Anthropic, OpenAI-compatible and Amazon Bedrock models optional.
- Pre-checks before the AI: alert search review, re-run as of yesterday and last week, volume and last event of
  the alert's hosts/indexes/sourcetypes, configuration changes, Observability metrics and detectors.
- Evidence references, computed confidence, reports flagged Verified / Not verified. Read-only, syntax-checked SPL.
- ServiceNow, automatic: the investigation is added to the incident (comments) or the event (description) the
  alert's Splunk Add-on for ServiceNow action opens.
- Reports and delivery errors written to the report index (sourcetypes opsagent:investigation, opsagent:delivery).
- Proxy, per-hour limit, report language (English, French).

Support: Ali Zemour, ali.zemour@gmail.com
