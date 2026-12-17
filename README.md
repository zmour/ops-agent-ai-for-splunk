# Ops Agent AI Investigator for Splunk

AI root-cause investigation for Splunk alerts. When an alert fires, Ops Agent AI reviews the alert search,
replays it against yesterday and last week, reads Splunk logs, Splunk Observability metrics and detectors and
recent configuration changes, then sends the probable cause, the evidence and the next steps to Microsoft Teams,
e-mail, Slack, Google Chat, a webhook and ServiceNow.

Two ways to run the same engine:

| | What | Docs |
|---|---|---|
| **Splunk add-on** | `TA-ops_agent_ai_for_splunk`: alert actions inside Splunk Cloud Platform or Splunk Enterprise, nothing to configure | [docs/add-on.md](docs/add-on.md) |
| **Engine (standalone server)** | the engine as a service with a web interface (Splunk sign-in, per-user visibility, settings), on Docker, Linux, Windows, AWS, Azure or Kubernetes | [server/README.md](server/README.md) |
| **GitLab CI** | tests, packages, AppInspect, GitLab Pages site, and installation on a Splunk Cloud stack through the ACS API | [docs/deploy-gitlab.md](docs/deploy-gitlab.md) |

## Highlights

- **Zero configuration**: Splunk AI Toolkit default model; Splunk Observability detected through the Splunk
  Infrastructure Monitoring Add-on. Anthropic, OpenAI-compatible (Azure OpenAI, OpenAI, vLLM, Ollama) and Amazon
  Bedrock models optional.
- **Evidence first**: every finding cites its evidence; confidence is computed from what was verified.
- **Read-only**: searches are syntax-checked, never write, and run with the alert owner's own access.
- **ServiceNow, automatically**: the investigation is added to the incident or event the alert's
  Splunk Add-on for ServiceNow action opens.

## Download

Packages are in [`releases/`](releases) and on the project site (GitLab Pages):

- `TA-ops_agent_ai_for_splunk-<version>.tgz`: the Splunk add-on;
- `ops-agent-ai-server-<version>.tar.gz` / `.zip`: the engine with its deployment files.

## Repository layout

| Path | What |
|---|---|
| `TA-ops_agent_ai_for_splunk/` | the add-on (UCC). Engine: `bin/opsagent_ai_core.py`; alert entry point: `bin/opsagent_ai_action.py` |
| `server/` | the standalone engine: `opsagent_server.py` (API + web interface), `Dockerfile`, `deploy/` per platform |
| `tests/` | unit tests of the engine and the server (fake Splunk and scripted model, no network) |
| `scripts/build.sh` | builds the add-on package in `dist/` |
| `scripts/build_server.sh` | builds the engine packages in `dist/` |
| `scripts/deploy_acs.sh` | AppInspect validation and installation on Splunk Cloud with ACS |
| `scripts/site.py` | builds the GitLab Pages site (`public/`) |
| `site/` | the site page and interface screenshots |
| `.gitlab-ci.yml` | the pipeline |

## Local commands

```bash
PYTHONPATH=TA-ops_agent_ai_for_splunk/bin:TA-ops_agent_ai_for_splunk/lib python3 -m pytest -q tests
bash scripts/build.sh && bash scripts/build_server.sh
python3 scripts/site.py
splunk-appinspect inspect dist/TA-*.tgz --mode precert --included-tags cloud
```

## Security

No secret is stored in this repository: webhook URLs and recipients live in each alert's configuration, model
keys are stored encrypted in Splunk, and the engine keeps its tokens in its own data folder (mode 600) or in
environment variables.

## License

Apache License 2.0. Author: Ali Zemour (ali.zemour@gmail.com).
