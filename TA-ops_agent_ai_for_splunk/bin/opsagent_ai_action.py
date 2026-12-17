"""Glue between Splunk's alert action runtime and opsagent_ai_core. Shared by every "Ops Agent AI → <channel>" action:
the channel is read from the action name."""
import json
import os

import opsagent_ai_core as core

ADDON = "TA-ops_agent_ai_for_splunk"
ACCOUNT_CONF = "ta_ops_agent_ai_account"
SETTINGS_CONF = "ta_ops_agent_ai_settings"
PREFIX = "ops_agent_ai_"
CHANNEL_PARAMS = {"teams": ("url",), "slack": ("url",), "google_chat": ("url",), "webhook": ("url",),
                  "email": ("to", "cc", "subject_prefix")}


def _conf(session_key, conf):
    from solnlib import conf_manager
    cfm = conf_manager.ConfManager(session_key, ADDON, realm=f"__REST_CREDENTIAL__#{ADDON}#configs/conf-{conf}")
    try:
        return cfm.get_conf(conf).get_all(only_current_app=True)
    except Exception:  # noqa: BLE001 — conf not created until the admin saves the page
        return {}


def load_config(session_key):
    settings = _conf(session_key, SETTINGS_CONF)
    return {"accounts": _conf(session_key, ACCOUNT_CONF), "proxy": settings.get("proxy"),
            "observability": settings.get("observability"), "advanced": settings.get("advanced")}


def _state_dir():
    try:
        from splunk.clilib.bundle_paths import make_splunkhome_path
        return make_splunkhome_path(["var", "run", "splunk", "ta_ops_agent_ai"])
    except ImportError:  # outside Splunk (tests)
        return None


def process_event(helper, *args, **kwargs):
    channel = helper.action_name[len(PREFIX):] if helper.action_name.startswith(PREFIX) else helper.action_name
    if channel not in CHANNEL_PARAMS:
        helper.log_error(f"Unknown Ops Agent channel '{channel}'.")
        return 3
    params = {p: helper.get_param(p) for p in CHANNEL_PARAMS[channel]}

    cfg = load_config(helper.session_key)
    adv = core.advanced_settings(cfg.get("advanced"))
    proxies = core.proxies_from(cfg.get("proxy"))
    server_uri = helper.settings.get("server_uri") or "https://127.0.0.1:8089"
    owner = core.Splunk(server_uri, session_key=helper.session_key)

    missing = [p for p, v in params.items() if not v]
    if missing:  # seen on scheduled alerts: the payload can lack a parameter that the alert does define
        saved, _ = core.saved_search(owner, helper.settings)
        for p in missing:
            params[p] = (saved or {}).get(f"action.{helper.action_name}.param.{p}") or params[p]
    required = "to" if channel == "email" else "url"
    if not params.get(required):
        _problem(helper, adv, channel, f"'{required}' is empty in the alert action and in the saved alert")
        return 3

    rows = []
    for event in helper.get_events():
        rows.append({k: core.clip(v, 2000) for k, v in event.items()
                     if not k.startswith("__mv_") and k != "rid" and v not in (None, "")})
        if len(rows) >= 20:
            break

    def run():
        rep = core.run_investigation(helper.settings, rows, owner, cfg,
                                     lambda token: core.Splunk(server_uri, bearer=token),
                                     proxies=proxies, state_dir=_state_dir(), log=helper.log_debug)
        # Once per investigation, inside it, so every action and the report index see the outcome.
        rep["servicenow"] = core.servicenow_enrich(owner, helper.settings, rows, rep)
        return rep

    dispatch_dir = os.path.dirname(helper.results_file)
    report, ran = core.get_or_run(dispatch_dir, run, wait_seconds=adv["max_seconds"])
    if ran:  # only the action that ran the investigation writes it to the report index
        helper.addevent(json.dumps(core.report_event(report), ensure_ascii=False, default=str),
                        sourcetype="opsagent:investigation")
        helper.writeevents(index=adv["report_index"], source="ops_agent_ai")
        if report.get("error"):
            helper.log_warn(f"AI investigation incomplete: {report['error']}")
        else:
            helper.log_info(f"AI investigation done ({report.get('steps')} steps, as {report.get('identity')}).")

    try:
        core.deliver(channel, params, report, owner, proxies)
    except Exception as e:  # noqa: BLE001
        _problem(helper, adv, channel, f"could not send the report: {e}")
        return 5
    helper.log_info(f"Report sent to {channel}.")
    return 0


def _problem(helper, adv, channel, error):
    """Log the error and write it to the report index: on Splunk Cloud the add-on's own log is not searchable."""
    helper.log_error(f"Ops Agent AI → {channel}: {error}")
    try:
        helper.addevent(json.dumps({"status": "delivery_error", "channel": channel, "error": core.clip(error, 1000),
                                    "alert": helper.settings.get("search_name", "")}, ensure_ascii=False),
                        sourcetype="opsagent:delivery")
        helper.writeevents(index=adv["report_index"], source="ops_agent_ai")
    except Exception as e:  # noqa: BLE001 — the log line above is still there
        helper.log_error(f"Could not write the error to index {adv['report_index']}: {e}")
