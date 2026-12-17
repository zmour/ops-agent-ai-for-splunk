"""Offline tests and replayed scenarios for Ops Agent AI 2.0 (no Splunk, no model).
Run: PYTHONPATH=<addon>/bin:<addon>/lib python3 -m pytest -q tests/"""
import json
import re

import pytest

import opsagent_ai_core as core

MISSING_LOGS_SPL = ('| tstats count WHERE index=* earliest=-24 latest=now BY sourcetype | eval state="exists"'
                    ' | append [| inputlookup sourcetype.csv | rename sourcetypename as sourcetype'
                    ' | eval state="missing"] | dedup sourcetype | search state="missing"')


class FakeSplunk:
    """Answers by SPL pattern; records every call."""

    def __init__(self, answers=None, syntax_errors=(), job_errors=(), connections=()):
        self.answers, self.syntax_errors, self.job_errs = answers or [], syntax_errors, list(job_errors)
        self.connections, self.calls = list(connections), []

    def search(self, spl, earliest, latest="now", max_rows=50, now=None):
        self.calls.append({"spl": spl, "earliest": earliest, "latest": latest, "now": now})
        for pattern, rows in self.answers:
            if re.search(pattern, spl):
                return rows, []
        return [], []

    def run_job(self, spl, earliest, latest="now", max_rows=50):
        self.calls.append({"job": spl})
        if self.job_errs:
            return [], self.job_errs
        return [{"ai_result_1": '{"tool": "submit_findings", "input": {}}'}], []

    def check_syntax(self, spl):
        return next((msg for pat, msg in self.syntax_errors if re.search(pat, spl)), None)

    def get_json(self, path, **params):
        if "aitk_llm_connection" in path:
            return self.connections
        if "current-context" in path:
            return {"entry": [{"content": {"username": "owner", "roles": ["user"]}}]}
        if path.endswith("/apps/local"):
            return {"entry": [{"name": "splunk_ta_sim", "content": {}}]}
        if "saved/searches" in path:
            return {"entry": [{"content": {"search": MISSING_LOGS_SPL, "dispatch.earliest_time": "-1d",
                                           "dispatch.latest_time": "now", "alert.severity": "4"}}]}
        raise RuntimeError("not found")


class ScriptedLLM:
    """Returns the given responses in order (Anthropic block format)."""

    def __init__(self, *responses):
        self.responses, self.seen = list(responses), []

    def create(self, system, tools, messages, force_tool=None):
        self.seen.append(messages)
        return self.responses.pop(0)


def call(name, args, i=1):
    return {"stop_reason": "tool_use", "content": [{"type": "tool_use", "id": f"t{i}", "name": name, "input": args}]}


def findings(confidence, evidence):
    return call("submit_findings", {"summary": "s", "root_cause": "rc", "confidence": confidence, "category": "configuration",
                                    "impact": "i", "evidence": evidence, "recommended_actions": [
                                        {"action": "fix the alert search", "risk": "low"}]}, 99)


# --- SPL hygiene ------------------------------------------------------------------
def test_lint_finds_time_modifier_without_unit():
    issues = core.lint_alert_search(MISSING_LOGS_SPL)
    assert any("earliest=-24" in i and "24 seconds" in i for i in issues)
    assert any("sourcetype.csv" in i for i in issues)
    assert not any("index=*" in i for i in issues)  # tstats on index=* is fine


def test_lint_ignores_correct_search():
    assert core.lint_alert_search("index=linux earliest=-24h | stats count by host") == []


def test_normalize_converts_iso_dates_and_refuses_raw_index_star():
    q = core.normalize_spl('search index=linux earliest="2026-12-11T21:35:00" | stats count')
    assert "2026" not in q and re.search(r"earliest=\d{10}", q)
    with pytest.raises(ValueError):
        core.normalize_spl("search index=* error | stats count")
    assert core.normalize_spl("| tstats count where index=* by index")  # aggregated: allowed


def test_splunk_search_tool_returns_parser_error_without_searching():
    s = FakeSplunk(syntax_errors=[(r"\(\(", "Unbalanced parentheses")])
    out = json.loads(core.Tools(s, 30).call("splunk_search", {"query": "index=x ((a OR b) | stats count"}))
    assert "Unbalanced parentheses" in out["error"][0]
    assert not s.calls


def test_splunk_search_tool_refuses_write_commands():
    with pytest.raises(ValueError):
        core.Tools(FakeSplunk(), 30).call("splunk_search", {"query": "index=x | outputlookup x.csv"})


# --- AI Toolkit ---------------------------------------------------------------------
CONNS = [{"name": "SPLUNKD", "provider": "Splunk Hosted Models", "model": "OpenAI GPT-OSS 120B"}]


@pytest.mark.parametrize("value,expected", [
    ("", ""), ("default", ""),
    ("SPLUNKD", ' connection="SPLUNKD"'),
    ("OpenAI GPT-OSS 120B", ' provider="Splunk Hosted Models" model="OpenAI GPT-OSS 120B"'),
    ("Anthropic:claude-sonnet-5-5", ' provider="Anthropic" model="claude-sonnet-5-5"'),
])
def test_toolkit_target(value, expected):
    assert core.toolkit_target(value, CONNS) == expected


def test_toolkit_reports_the_ai_command_error():
    s = FakeSplunk(job_errors=["Error in 'ai' command: Not enough max completion tokens"], connections=CONNS)
    llm = core.LLMClient({"provider": "ai_toolkit", "model": "OpenAI GPT-OSS 120B"}, splunk=s)
    with pytest.raises(RuntimeError, match="max completion tokens"):
        llm.create("sys", [], [{"role": "user", "content": "hi"}])
    assert 'provider="Splunk Hosted Models"' in s.calls[0]["job"]


def test_compaction_keeps_every_step_when_shortening_is_enough():
    turns = ["TOOL RESULT: " + "x" * 5000 for _ in range(6)] + ["ASSISTANT: a", "TOOL RESULT: last"]
    out = core.compact_turns(turns, 8000)
    assert len(out) == len(turns) and out[-1] == "TOOL RESULT: last" and "[compacted]" in out[0]


# --- confidence ---------------------------------------------------------------------
EVIDENCE = [{"ref": "E1", "kind": "config", "ok": True}, {"ref": "E2", "kind": "logs", "ok": True},
            {"ref": "E3", "kind": "logs", "ok": False}]


def test_unsupported_claim_is_capped_and_flagged():
    f = core.score_findings({"confidence": 85, "evidence": [{"source": "alert", "detail": "26 h without data"}]},
                            EVIDENCE)
    assert f["confidence"] == 25 and f["verified"] is False and "Not verified" in f["missing"]


def test_failed_search_does_not_count_as_evidence():
    f = core.score_findings({"confidence": 85, "evidence": [{"ref": "E3", "source": "s", "detail": "d"}]}, EVIDENCE)
    assert f["confidence"] == 25 and f["evidence"][0]["verified"] is False


def test_two_independent_kinds_allow_high_confidence():
    f = core.score_findings({"confidence": 95, "evidence": [{"ref": "E1", "source": "a", "detail": "b"},
                                                            {"ref": "[E2]", "source": "c", "detail": "d"}]}, EVIDENCE)
    assert f["confidence"] == 90 and f["verified"] is True


# --- pre-checks -----------------------------------------------------------------------
def test_precollect_with_o11y_and_baseline():
    s = FakeSplunk(answers=[(r"sim flow", [{"_value": "93", "host": "web-01", "metric_name": "cpu.utilization"}]),
                            (r"tstats count as count_7d", [{"host": "web-01", "count_7d": "0"}])])
    tools = core.Tools(s, 30, {"sim": True, "api": False})
    issues = core.precollect(tools, {"search": "index=app host=web-01 error", "earliest": "-30m"},
                             [{"host": "web-01", "service": "checkout"}], 30, now=lambda: 1_800_000_000)
    assert issues == []
    titles = [e["title"] for e in tools.evidence]
    assert any("yesterday" in t for t in titles) and any("week ago" in t for t in titles)
    assert any(c.get("now") == 1_800_000_000 - 86400 for c in s.calls)  # re-run as of yesterday
    flows = [c["spl"] for c in s.calls if "sim flow" in c["spl"]]
    assert any("cpu.utilization" in f and "web-01" in f for f in flows)
    assert any("sf_service" in f and "checkout" in f for f in flows)


def test_precollect_never_reruns_an_alert_search_that_writes():
    s = FakeSplunk()
    core.precollect(core.Tools(s, 30), {"search": "index=x | outputlookup y.csv"}, [], 30)
    assert not any("outputlookup" in c["spl"] for c in s.calls)


# --- replayed scenarios (end to end, scripted model) ------------------------------------
def run(splunk, llm, rows, settings=None):
    settings = settings or {"search_name": "Splunk alert for missing logs", "search_uri": "/saved/searches/x"}
    return core.run_investigation(settings, rows, splunk, {}, lambda t: splunk, llm=llm)


def test_scenario_missing_logs_alert_with_broken_search():
    """23:59 tonight: earliest=-24 made 330 sourcetypes look missing. The report must say so, verified."""
    s = FakeSplunk(answers=[(r"count_7d", [{"index": "linux", "sourcetype": "linux_audit", "count_7d": "9000000",
                                             "minutes_since_last": "0"}])])
    class CitingLLM(ScriptedLLM):
        def create(self, system, tools, messages, force_tool=None):
            ref = re.search(r"\[(E\d+)\] \(logs, ok\) Data volume", messages[0]["content"]).group(1)
            self.seen.append(messages)
            return findings(80, [{"ref": "E1", "source": "alert search", "detail": "earliest=-24 is 24 seconds"},
                                 {"ref": ref, "source": "tstats", "detail": "linux_audit: 9,000,000 events in 24 h"}])

    llm = CitingLLM()
    rep = run(s, llm, [{"sourcetype": "linux_audit", "state": "missing"}])
    assert any("earliest=-24" in i for i in rep["alert_issues"])
    first = llm.seen[0][0]["content"]
    assert "Problems found in the alert search" in first and "[E1] (config, ok)" in first
    assert "9000000" in first  # the real volume reached the model
    assert rep["findings"]["verified"] is True and rep["findings"]["confidence"] == 80
    card = json.dumps(core.teams_payload(rep), ensure_ascii=False)
    assert "Verified" in card and "Problems in the alert search" in card and "[E1]" in card


def test_scenario_simulated_alert_claim_without_proof():
    """23:44 tonight: the model repeated the alert's own values with 85 %. Now capped and flagged."""
    s = FakeSplunk()
    llm = ScriptedLLM(call("splunk_search", {"query": "index=linux earliest=2026-12-11T21:35:00 | stats count"}),
                      findings(85, [{"ref": "", "source": "alert", "detail": "last event 2026-12-11 21:35"}]))
    rep = run(s, llm, [{"index": "linux", "last_event": "2026-12-11 21:35", "hours_without_data": "26"}],
              {"search_name": "TEST", "search_uri": ""})
    assert rep["findings"]["confidence"] == 25 and rep["findings"]["verified"] is False
    assert not any("2026-12-11T21:35" in c.get("spl", "") for c in s.calls)  # ISO date converted before Splunk
    text = core.summary_text(rep)
    assert "Not verified" in text and "⚠" in text


def test_email_and_webhook_payloads_still_build():
    rep = {"alert": {"name": "A", "results_link": "https://x"}, "language": "fr", "alert_issues": ["i"],
           "findings": core.score_findings({"confidence": 50, "evidence": [], "recommended_actions": []}, [])}
    assert "Non vérifié" in core.summary_text(rep)
    assert "sendemail" in core.email_search(["a@b.co"], [], "[Ops]", rep)
    assert core.webhook_payload(rep)["alert_issues"] == ["i"]


# --- regressions found on the live stack (2.0.0) -------------------------------------
class _Resp:
    def __init__(self, status, body):
        import io
        self.status, self.reason, self.headers, self.body = status, "x", [], io.BytesIO(body.encode())


def _splunk_with(post):
    s = object.__new__(core.Splunk)
    s.service = type("Svc", (), {"post": staticmethod(post)})()
    return s


def test_check_syntax_uses_post_and_only_blocks_on_400():
    from splunklib.binding import HTTPError
    seen = []

    def ok(path, **kw):
        seen.append(path)
    assert _splunk_with(ok).check_syntax("| tstats count where index=x") is None and seen == ["/services/search/parser"]

    def refused(path, **kw):
        raise HTTPError(_Resp(405, '{"messages":[{"type":"FATAL","text":"The method is not allowed."}]}'))
    assert _splunk_with(refused).check_syntax("index=x") is None  # never blocks every search again

    def bad(path, **kw):
        raise HTTPError(_Resp(400, '{"messages":[{"type":"FATAL","text":"unbalanced parentheses"}]}'))
    assert _splunk_with(bad).check_syntax("index=x ((") == "unbalanced parentheses"


def test_saved_search_uri_is_decoded_once():
    s = FakeSplunk()
    seen = []
    real = s.get_json
    s.get_json = lambda path, **kw: (seen.append(path), real(path, **kw))[1]
    run(s, ScriptedLLM(findings(50, [])), [],
        {"search_name": "T", "search_uri": "/servicesNS/a%40b.com/app/saved/searches/TEST%20-%20X"})
    assert "/servicesNS/a@b.com/app/saved/searches/TEST - X" in seen


# --- 2.0.2 -------------------------------------------------------------------------------
def test_saved_search_falls_back_to_app_and_name():
    class S(FakeSplunk):
        def get_json(self, path, **kw):
            if path.startswith("/servicesNS/nobody/ops_monitoring/saved/searches/Missing logs"):
                return {"entry": [{"content": {"search": "| tstats count earliest=-24"}}]}
            raise RuntimeError("HTTP 404")
    c, err = core.saved_search(S(), {"search_uri": "/servicesNS/x/y/saved/searches/z", "app": "ops_monitoring",
                                     "search_name": "Missing logs", "owner": "someone"})
    assert c["search"].startswith("| tstats") and err is None


def test_saved_search_error_is_reported():
    class S(FakeSplunk):
        def get_json(self, path, **kw):
            if "saved/searches" in path:
                raise RuntimeError("HTTP 404")
            return super().get_json(path, **kw)
    rep = run(S(), ScriptedLLM(findings(50, [])), [], {"search_name": "T", "app": "A", "search_uri": "/u"})
    assert "404" in rep["saved_search_error"] and "saved_search_error" in core.report_event(rep)


def test_toolkit_falls_back_to_default_model():
    class S(FakeSplunk):
        def run_job(self, spl, earliest, latest="now", max_rows=50):
            self.calls.append({"job": spl})
            if "connection=" in spl:
                return [], ['Error in \'ai\' command: No configuration found for connection "GONE"']
            return [{"ai_result_1": '{"tool": "splunk_search", "input": {"query": "index=x"}}'}], []
    s = S()
    out = core.LLMClient({"provider": "ai_toolkit", "model": "GONE"}, splunk=s).create(
        "sys", [], [{"role": "user", "content": "hi"}])
    assert out["content"][0]["name"] == "splunk_search" and "connection=" not in s.calls[-1]["job"]


def test_action_reads_missing_url_back_from_the_saved_alert(monkeypatch):
    import opsagent_ai_action as action
    sent = {}

    class Helper:
        action_name = "ops_agent_ai_teams"
        session_key = "k"
        results_file = "/tmp/opsagent_test/results.csv.gz"
        settings = {"search_name": "A", "app": "ops_monitoring", "server_uri": "https://x:8089"}
        def get_param(self, p): return None
        def get_events(self): return iter([{"host": "h"}])
        def log_error(self, m): sent.setdefault("errors", []).append(m)
        def log_info(self, m): pass
        def log_warn(self, m): pass
        def log_debug(self, m): pass
        def addevent(self, e, sourcetype): sent.setdefault("events", []).append(sourcetype)
        def writeevents(self, index, source): pass

    monkeypatch.setattr(action, "load_config", lambda k: {})
    monkeypatch.setattr(core, "Splunk", lambda *a, **k: object())
    monkeypatch.setattr(core, "saved_search", lambda s, settings: (
        {"action.ops_agent_ai_teams.param.url": "https://hook.example/x"}, None))
    monkeypatch.setattr(core, "get_or_run", lambda d, fn, wait_seconds: ({"alert": {"name": "A"}}, False))
    monkeypatch.setattr(core, "deliver", lambda ch, params, rep, owner, proxies: sent.update(params))
    assert action.process_event(Helper()) == 0 and sent["url"] == "https://hook.example/x"

    monkeypatch.setattr(core, "saved_search", lambda s, settings: (None, "404"))
    sent.clear()
    assert action.process_event(Helper()) == 3 and sent["events"] == ["opsagent:delivery"]


# --- 2.0.3 -------------------------------------------------------------------------------
API_SPL = 'index=web_prod sourcetype=api_access uri="*v2*" | stats sum(e) as errors by serviceName'


def test_entities_from_alert_spl_and_loose_field_names():
    ent = core.alert_entities([{"serviceName": "CHECKOUT_TRANSACTION", "Host_Name": "web-01"}], API_SPL)
    assert ent["index"] == ["web_prod"] and ent["sourcetype"] == ["api_access"]
    assert ent["service"] == ["CHECKOUT_TRANSACTION"] and ent["host"] == ["web-01"]


def test_lint_flags_name_window_mismatch():
    issues = core.lint_alert_search(API_SPL, "[WEB][PROD][CRITICAL] % 5xx > 0.05% [15min]", "-7d@h")
    assert any("15min" in i and "-7d@h" in i for i in issues)
    assert core.lint_alert_search(API_SPL, "errors [15min]", "-15m") == []
    assert core.lint_alert_search(API_SPL, "errors [1h]", "-2h") == []


SNOW_INCIDENT_ALERT = {
    "actions": "email, snow_incident",
    "action.snow_incident.param.account": "snow",
    "action.snow_incident.param.correlation_id": "$result.correlation_id$",
    "action.snow_incident.param.short_description": "$name$",
    "action.snow_incident.param.assignment_group": "$result.assignment_group$",
    "action.snow_incident.param.configuration_item": "$result.ci_identifier$",
    "action.snow_incident.param.custom_fields": "description=$name$ for Splunk Cloud||comment",
    "action.snow_incident.param.scripted_endpoint": "/api/now/v1/table/incident",
    "action.snow_incident.param.urgency": "$result.urgency$",
}
SETTINGS = {"search_name": "index_data_missing_24h", "app": "ops_monitoring", "sid": "s1"}


def test_servicenow_fields_follow_the_alert_action():
    row = {"correlation_id": "IDX-linux", "assignment_group": "Platform Ops", "ci_identifier": "splunk"}
    f, why = core.servicenow_fields(SNOW_INCIDENT_ALERT, SETTINGS, row)
    assert why is None and f["account"] == "snow" and f["correlation_id"] == "IDX-linux"
    assert f["short_description"] == "index_data_missing_24h" and f["ci_identifier"] == "splunk"
    assert "urgency" not in f and "scripted_endpoint" not in f  # unresolvable token dropped, unsupported skipped


def test_servicenow_skipped_without_a_known_correlation_id():
    f, why = core.servicenow_fields(SNOW_INCIDENT_ALERT, SETTINGS, {"assignment_group": "Platform Ops"})
    assert f is None and "correlation_id" in why
    f, why = core.servicenow_fields({"actions": "email"}, SETTINGS, {})
    assert f is None and "no ServiceNow" in why


def test_servicenow_enrich_updates_the_same_incident():
    class S(FakeSplunk):
        def get_json(self, path, **kw):
            return {"entry": [{"content": SNOW_INCIDENT_ALERT}]}

        def run_job(self, spl, earliest, latest="now", max_rows=50):
            self.calls.append({"job": spl})
            return [{"Incident Number": "INC0012345", "Correlation ID": "IDX-linux"}], []
    s = S()
    rep = {"alert": {"name": "A"}, "findings": core.score_findings({"confidence": 70, "summary": "late data",
                                                                    "evidence": []}, [])}
    out = core.servicenow_enrich(s, SETTINGS, [{"correlation_id": "IDX-linux"}], rep)
    assert out == {"status": "updated", "correlation_id": "IDX-linux", "incident": "INC0012345", "account": "snow"}
    spl = s.calls[-1]["job"]
    assert spl.endswith("| snowincidentstream") and 'correlation_id="IDX-linux"' in spl and "[Ops Agent AI]" in spl
    rep["servicenow"] = out
    assert "INC0012345" in core.summary_text(rep) and "INC0012345" in json.dumps(core.teams_payload(rep))


SNOW_EVENT_ALERT = {  # a typical "missing data" alert with the event action
    "actions": "email, snow_event",
    "action.snow_event.param.account": "events",
    "action.snow_event.param.custom_fields": "source=splunk",
    "action.snow_event.param.description": "$result.description$",
    "action.snow_event.param.node": "$result.node$",
    "action.snow_event.param.resource": "$result.resource$",
    "action.snow_event.param.severity": "$result.severity$",
    "action.snow_event.param.type": "SplunkEvent",
}


def test_servicenow_event_rows_one_per_resource():
    rows = [{"node": "splunk", "resource": "linux/syslog", "severity": "3", "description": "1234: KO [x]"},
            {"node": "splunk", "resource": "linux/syslog", "severity": "3", "description": "dup"},
            {"node": "splunk", "resource": "app/json", "severity": "3"}]
    ev, why = core.servicenow_event_rows(SNOW_EVENT_ALERT, SETTINGS, rows)
    assert why is None and [e["resource"] for e in ev] == ["linux/syslog", "app/json"]
    assert ev[0]["type"] == "SplunkEvent" and ev[0]["account"] == "events" and "description" not in ev[1]
    ev, why = core.servicenow_event_rows(SNOW_EVENT_ALERT, SETTINGS, [{"severity": "3"}])
    assert ev is None and "do not provide" in why


def test_servicenow_enrich_resends_the_events():
    class S(FakeSplunk):
        def get_json(self, path, **kw):
            return {"entry": [{"content": SNOW_EVENT_ALERT}]}

        def run_job(self, spl, earliest, latest="now", max_rows=50):
            self.calls.append({"job": spl})
            return [{"Sys Id": "abc"}], []
    s = S()
    rep = {"alert": {"name": "Missing Data Detection"},
           "findings": core.score_findings({"confidence": 70, "summary": "late data [E1]", "evidence": []}, [])}
    rows = [{"node": "splunk", "resource": "linux/syslog", "severity": "3", "description": "1234: KO"},
            {"node": "splunk", "resource": "app/json", "severity": "3", "description": "1234: KO"}]
    out = core.servicenow_enrich(s, SETTINGS, rows, rep)
    assert out["status"] == "updated" and out["kind"] == "event" and out["events"] == 2
    spl = s.calls[-1]["job"]
    assert spl.startswith("| makeresults count=2") and spl.endswith("| snoweventstream") and "append" not in spl
    assert '_i=2, "app/json"' in spl and "1234: KO\\n\\n[Ops Agent AI]" not in spl  # newline kept raw
    assert "1234: KO\n\n[Ops Agent AI]" in spl
    rep["servicenow"] = out
    assert "events" in core.summary_text(rep)


def test_servicenow_enrich_never_raises():
    class S(FakeSplunk):
        def get_json(self, path, **kw):
            raise RuntimeError("boom")
    out = core.servicenow_enrich(S(), SETTINGS, [], {"alert": {}})
    assert out["status"] == "skipped" and "boom" in out["reason"]


def test_snow_line_without_correlation_id():
    assert core.snow_line({"servicenow": {"status": "updated", "incident": "INC1"}}) == "✅ INC1"
    assert core.snow_line({"servicenow": {"status": "updated", "incident": "INC1", "correlation_id": "x"}}) == \
        "✅ INC1 (correlation_id x)"
