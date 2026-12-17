import json
import os
import re
import stat
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server"))
import opsagent_server as srv  # noqa: E402
import requests  # noqa: E402

SPLUNK_HOOK = {"sid": "scheduler__a__RMD5", "search_name": "Missing Data Detection", "app": "monitoring",
               "owner": "alice", "results_link": "https://stack/app/search/search?sid=x",
               "result": {"resource": "linux/syslog", "severity": "3", "empty": ""}}
REPORT = {"alert": {"name": "Missing Data Detection", "app": "monitoring"}, "identity": "x",
          "findings": {"confidence": 70, "summary": "late data", "root_cause": "forwarder down", "evidence": [],
                       "recommended_actions": [{"action": "restart", "risk": "low"}]}}


class FakeClient:
    def __init__(self, visible):
        self.visible = visible

    def get_json(self, path, **kw):
        assert path == "/servicesNS/-/-/saved/searches"
        return {"entry": [{"name": n, "acl": {"app": a}} for a, n in self.visible]}


def fake_login(users):
    def login(cfg, token="", username="", password=""):
        if token not in users:
            raise RuntimeError("Token refusé par Splunk.")
        name, roles, visible = users[token]
        return name, roles, FakeClient(visible)
    return login


@pytest.fixture
def app(tmp_path):
    env = {"OPSAGENT_SPLUNK_URL": "https://stack:8089", "OPSAGENT_INGEST_TOKEN": "s3cret-ingest",
           "OPSAGENT_TEAMS_URL": "https://teams.example/hook"}
    delivered = []

    def investigate(cfg, settings, row):
        return {"alert": {"name": settings["search_name"]}, "findings": REPORT["findings"], "rows": [row]}, object()

    def deliver(channel, params, rep, splunk, proxies=None):
        delivered.append((channel, params))

    users = {"tok-user": ("alice", ["user"], {("monitoring", "Missing Data Detection")}),
             "tok-admin": ("root", ["sc_admin"], set())}
    a = srv.App(str(tmp_path), env, investigate, deliver, fake_login(users))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), a.handler())
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    a.base = f"http://127.0.0.1:{httpd.server_port}"
    a.delivered = delivered
    yield a
    httpd.shutdown()


def wait_done(app, rid):
    for _ in range(50):
        item = app.store.get(rid)
        if item["status"] != "running":
            return item
        time.sleep(0.05)
    raise AssertionError("still running")


def login(app, token):
    s = requests.Session()
    r = s.post(app.base + "/login", data={"token": token}, allow_redirects=False)
    assert r.status_code == 303, r.text
    return s


def csrf(s, app, path):
    return re.search(r'name=csrf value="([^"]+)"', s.get(app.base + path).text).group(1)


def test_parse_alert_kinds():
    kind, settings, row = srv.parse_alert(SPLUNK_HOOK)
    assert kind == "splunk" and settings["sid"] == "scheduler__a__RMD5" and row == {"resource": "linux/syslog",
                                                                                   "severity": "3"}
    assert srv.parse_alert({"sender": srv.core.USER_AGENT, **REPORT})[0] == "report"
    with pytest.raises(ValueError):
        srv.parse_alert({"hello": 1})


def test_ingest_needs_the_token(app):
    assert requests.post(app.base + "/api/alerts", json=SPLUNK_HOOK).status_code == 401
    assert requests.post(app.base + "/api/alerts?token=wrong", json=SPLUNK_HOOK).status_code == 401
    assert requests.post(app.base + "/api/alerts?token=s3cret-ingest", data="not json").status_code == 400


def test_splunk_alert_is_investigated_and_delivered_once(app):
    r = requests.post(app.base + "/api/alerts?token=s3cret-ingest", json=SPLUNK_HOOK)
    assert r.status_code == 202
    item = wait_done(app, r.json()["id"])
    assert item["status"] == "done" and item["deliveries"] == {"teams": "ok"}
    assert app.delivered == [("teams", {"url": "https://teams.example/hook"})]
    again = requests.post(app.base + "/api/alerts", json=SPLUNK_HOOK, headers={"Authorization": "Bearer s3cret-ingest"})
    assert again.json() == {"status": "duplicate"}


def test_addon_report_is_stored_without_delivery(app):
    r = requests.post(app.base + "/api/alerts?token=s3cret-ingest", json={"sender": srv.core.USER_AGENT, **REPORT})
    assert r.status_code == 202 and app.store.get(r.json()["id"])["source"] == "add-on" and app.delivered == []


def test_users_only_see_alerts_their_splunk_access_reads(app):
    seen = requests.post(app.base + "/api/alerts?token=s3cret-ingest", json=SPLUNK_HOOK).json()["id"]
    hidden = requests.post(app.base + "/api/alerts?token=s3cret-ingest",
                           json={**SPLUNK_HOOK, "sid": "other", "search_name": "Secret SOC alert", "app": "soc"}).json()["id"]
    wait_done(app, seen), wait_done(app, hidden)
    alice = login(app, "tok-user")
    home = alice.get(app.base + "/").text
    assert "Missing Data Detection" in home and "Secret SOC alert" not in home
    assert alice.get(app.base + f"/r/{hidden}").status_code == 404
    assert "forwarder down" in alice.get(app.base + f"/r/{seen}").text
    assert "Secret SOC alert" in login(app, "tok-admin").get(app.base + "/").text


def test_bad_login_and_anonymous_access(app):
    assert requests.post(app.base + "/login", data={"token": "nope"}).status_code == 401
    r = requests.get(app.base + "/", allow_redirects=False)
    assert r.status_code == 303 and r.headers["Location"] == "/login"
    assert requests.get(app.base + "/healthz").json()["ok"] is True


def test_settings_admin_only_csrf_and_secrets(app, tmp_path):
    assert login(app, "tok-user").get(app.base + "/settings").status_code == 404
    admin = login(app, "tok-admin")
    page = admin.get(app.base + "/settings").text
    assert "s3cret-ingest" not in page and "fixé par variable" in page
    assert admin.post(app.base + "/settings", data={"ai.model": "x"}).status_code == 403  # no CSRF token
    token = csrf(admin, app, "/settings")
    r = admin.post(app.base + "/settings", data={"csrf": token, "ai.provider": "anthropic", "ai.model": "claude-x",
                                                 "ai.api_key": "sk-1", "splunk_url": "https://evil:8089"})
    assert "Paramètres enregistrés" in r.text and "sk-1" not in r.text
    cfg = app.config.load()
    assert cfg["ai"]["model"] == "claude-x" and cfg["ai"]["api_key"] == "sk-1"
    assert cfg["splunk_url"] == "https://stack:8089"  # set by the environment: not changeable from the page
    admin.post(app.base + "/settings", data={"csrf": token, "ai.api_key": ""})
    assert app.config.load()["ai"]["api_key"] == "sk-1"  # empty secret keeps the current one
    assert stat.S_IMODE(os.stat(tmp_path / "config.json").st_mode) == 0o600


def test_core_config_mapping():
    cfg = json.loads(json.dumps(srv.DEFAULTS))
    assert srv.core_config(cfg)["accounts"] == {}  # Splunk AI Toolkit default model
    cfg["ai"].update(provider="openai_compatible", model="gpt", api_key="k", base_url="https://x/v1")
    assert srv.core_config(cfg)["accounts"]["server"] == {"provider": "openai_compatible", "model": "gpt",
                                                          "api_key": "k", "base_url": "https://x/v1"}
