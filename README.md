# Ops Agent AI Investigator for Splunk

AI root-cause investigation for Splunk alerts. When an alert fires, Ops Agent AI reviews the alert search,
replays it against yesterday and last week, reads Splunk logs, Splunk Observability metrics and detectors and
recent configuration changes, then sends the probable cause, the evidence and the next steps to Microsoft Teams,
e-mail, Slack, Google Chat, a webhook and ServiceNow.

This repository is the **Splunk add-on** `TA-ops_agent_ai_for_splunk`: alert actions inside Splunk Cloud Platform
or Splunk Enterprise, nothing to configure.

| | Docs |
|---|---|
| **Add-on** | [docs/add-on.md](docs/add-on.md) |
| **GitLab CI**: tests, package, AppInspect, GitLab Pages site, installation on Splunk Cloud through the ACS API | [docs/deploy-gitlab.md](docs/deploy-gitlab.md) |

**Server version**: the same engine as a standalone service with a web interface (Splunk sign-in, per-user
visibility, settings), on Docker, Linux, Windows, AWS, Azure or Kubernetes, is a separate project:
[ops-agent-ai-engine-for-splunk](https://github.com/zmour/ops-agent-ai-engine-for-splunk).

## Highlights

- **Zero configuration**: Splunk AI Toolkit default model; Splunk Observability detected through the Splunk
  Infrastructure Monitoring Add-on. Anthropic, OpenAI-compatible (Azure OpenAI, OpenAI, vLLM, Ollama) and Amazon
  Bedrock models optional.
- **Evidence first**: every finding cites its evidence; confidence is computed from what was verified.
- **Read-only**: searches are syntax-checked, never write, and run with the alert owner's own access.
- **ServiceNow, automatically**: the investigation is added to the incident or event the alert's
  Splunk Add-on for ServiceNow action opens.

## Download

The add-on package `TA-ops_agent_ai_for_splunk-<version>.tgz` is in [`releases/`](releases) and on the project
site (GitLab Pages). Server packages are in the [engine project](https://github.com/zmour/ops-agent-ai-engine-for-splunk/tree/main/releases).

## Repository layout

| Path | What |
|---|---|
| `TA-ops_agent_ai_for_splunk/` | the add-on (UCC). Engine: `bin/opsagent_ai_core.py`; alert entry point: `bin/opsagent_ai_action.py` |
| `tests/` | unit tests of the engine (fake Splunk and scripted model, no network) |
| `scripts/build.sh` | builds the add-on package in `dist/` |
| `scripts/deploy_acs.sh` | AppInspect validation and installation on Splunk Cloud with ACS |
| `scripts/site.py` | builds the GitLab Pages site (`public/`) |
| `site/` | the site page and interface screenshots |
| `.gitlab-ci.yml` | the pipeline |

## Local commands

```bash
PYTHONPATH=TA-ops_agent_ai_for_splunk/bin:TA-ops_agent_ai_for_splunk/lib python3 -m pytest -q tests
bash scripts/build.sh
python3 scripts/site.py
splunk-appinspect inspect dist/TA-*.tgz --mode precert --included-tags cloud
```

## Security

No secret is stored in this repository: webhook URLs and recipients live in each alert's configuration, model
keys are stored encrypted in Splunk.

## License

Apache License 2.0. Author: Ali Zemour (ali.zemour@gmail.com).
