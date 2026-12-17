# GitLab CI: build, vet and deploy to Splunk Cloud

The repository is ready for GitLab (`.gitlab-ci.yml`). Push it to a GitLab project, then:

| Stage | Job | What it does |
|---|---|---|
| test | `unit-tests` | engine and server tests (no network, fake Splunk and scripted model) |
| package | `package` | `dist/TA-ops_agent_ai_for_splunk-<version>.tgz` (add-on) and `dist/ops-agent-ai-server-<version>.tar.gz` / `.zip` (engine) |
| vet | `appinspect` | Splunk AppInspect, cloud tags; fails on any error or failure |
| deploy | `pages` | static site with downloads (GitLab Pages), default branch only |
| deploy | `deploy-splunk-cloud` | **manual**: installs or upgrades the add-on on a Splunk Cloud stack with the ACS API |

## Deploy to a Splunk Cloud stack

`scripts/deploy_acs.sh` follows Splunk's documented ACS flow for private apps on Victoria Experience: it
gets an AppInspect token with a splunk.com account, validates the package with AppInspect (tag
`private_victoria`), then installs it with `POST https://admin.splunk.com/<stack>/adminconfig/v2/apps/victoria`.

1. Create the CI/CD variables (Settings › CI/CD › Variables), **masked and protected**:

   | Variable | Value |
   |---|---|
   | `SPLUNK_STACK` | stack name: `mycompany` for `mycompany.splunkcloud.com` |
   | `ACS_TOKEN` | Splunk Cloud authentication token of an `sc_admin` user (Settings › Tokens) |
   | `SPLUNKCOM_USERNAME` / `SPLUNKCOM_PASSWORD` | splunk.com account used for AppInspect |

   For several stacks (test, production), scope the variables to GitLab environments.
2. If your stack restricts ACS access by IP address, add the runner's egress IP to that allow list.
3. Run the pipeline on the default branch, then start `deploy-splunk-cloud` by hand.
4. Check in Splunk: Apps › Manage Apps shows the new version.

From a workstation, the same script works:

```bash
bash scripts/build.sh
SPLUNK_STACK=mycompany ACS_TOKEN=... SPLUNKCOM_USERNAME=... SPLUNKCOM_PASSWORD=... bash scripts/deploy_acs.sh
```

Splunk Enterprise has no ACS: install the package from the `package` job artifact (Apps › Install app from
file, or the deployer for a search head cluster).

## Engine (standalone server)

The `package` job also builds the engine package. Deployment targets (Docker, Linux, Windows, AWS, Azure,
Kubernetes) are in [`server/README.md`](../server/README.md). To deploy the engine from GitLab, add a job
that builds the image (`docker build -t $CI_REGISTRY_IMAGE/server:$CI_COMMIT_SHORT_SHA dist/ops-agent-ai-server-*`)
and applies `deploy/kubernetes/opsagent.yaml` or registers `deploy/aws/ecs-task-definition.json` with your
cloud credentials.

## Releases

1. Bump the version in `TA-ops_agent_ai_for_splunk/VERSION`, `app.manifest`, `default/app.conf` (`version` and
   `[install] build`), `appserver/static/openapi.json` and `appserver/static/js/build/globalConfig.json`, and add
   release notes to `README.txt`.
2. Push; the pipeline builds, vets and publishes the site.
3. Copy the validated packages into `releases/` so the site keeps offering them.
