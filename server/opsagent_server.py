"""Ops Agent AI server: the add-on's investigation engine as a standalone service with a web interface.

- POST /api/alerts      Splunk sends alerts here (Splunk "Webhook" alert action, or the add-on's
                        "Ops Agent AI -> Webhook" action). Splunk webhooks are investigated with the configured
                        Splunk token and AI model, then sent to the configured channels; add-on reports are stored.
- /                     Investigations, each user seeing only alerts their own Splunk access can read.
- /settings             Admin page: Splunk URL and token, AI model, channels, proxy, limits.
- /healthz              Liveness.

Configuration: environment variables (OPSAGENT_*), then data/config.json written by /settings.
Only the standard library plus the libraries bundled with the add-on (requests, splunklib).
"""
import hmac
import html
import json
import logging
import os
import re
import secrets
import ssl
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

HERE = Path(__file__).resolve().parent
for _p in (HERE.parent / "lib", HERE.parent / "TA-ops_agent_ai_for_splunk" / "lib",
           HERE.parent / "TA-ops_agent_ai_for_splunk" / "bin", HERE):
    if _p.is_dir():
        sys.path.insert(0, str(_p))

import requests  # noqa: E402 — bundled with the add-on
import opsagent_ai_core as core  # noqa: E402

_V = [p for p in (HERE / "VERSION", HERE.parent / "TA-ops_agent_ai_for_splunk" / "VERSION") if p.exists()]
VERSION = _V[0].read_text().strip() if _V else "dev"
LOG = logging.getLogger("opsagent")
SESSION_TTL = 8 * 3600
VISIBILITY_TTL = 300
MAX_BODY = 1024 * 1024
PROVIDERS = {"ai_toolkit": "Splunk AI Toolkit (modèle par défaut de Splunk)", "anthropic": "Anthropic",
             "openai_compatible": "Compatible OpenAI (Azure OpenAI, OpenAI, vLLM, Ollama…)",
             "bedrock": "Amazon Bedrock (clé API)"}
CHANNELS = {"teams": "Microsoft Teams (URL Workflows)", "email": "E-mail (destinataires, via Splunk)",
            "slack": "Slack (URL webhook)", "google_chat": "Google Chat (URL webhook)", "webhook": "Webhook JSON (URL)"}

# --- configuration ------------------------------------------------------------------------
DEFAULTS = {
    "splunk_url": "", "splunk_token": "", "ingest_token": "", "public_url": "", "proxy": "",
    "admin_roles": "admin,sc_admin",
    "ai": {"provider": "ai_toolkit", "model": "", "api_key": "", "base_url": "", "region": ""},
    "observability": {"access_token": "", "realm": ""},
    "channels": {k: "" for k in CHANNELS},
    "advanced": {"language": "fr", "max_steps": "8", "max_seconds": "300", "max_per_hour": "30",
                 "window_minutes": "30", "workers": "2"},
}
SECRET_KEYS = {"splunk_token", "ingest_token", "ai.api_key", "observability.access_token"}
ENV = {"splunk_url": "OPSAGENT_SPLUNK_URL", "splunk_token": "OPSAGENT_SPLUNK_TOKEN",
       "ingest_token": "OPSAGENT_INGEST_TOKEN", "public_url": "OPSAGENT_PUBLIC_URL", "proxy": "OPSAGENT_PROXY",
       "admin_roles": "OPSAGENT_ADMIN_ROLES", "ai.provider": "OPSAGENT_AI_PROVIDER", "ai.model": "OPSAGENT_AI_MODEL",
       "ai.api_key": "OPSAGENT_AI_API_KEY", "ai.base_url": "OPSAGENT_AI_BASE_URL", "ai.region": "OPSAGENT_AI_REGION",
       "observability.access_token": "OPSAGENT_O11Y_TOKEN", "observability.realm": "OPSAGENT_O11Y_REALM",
       "channels.teams": "OPSAGENT_TEAMS_URL", "channels.email": "OPSAGENT_EMAIL_TO",
       "channels.slack": "OPSAGENT_SLACK_URL", "channels.google_chat": "OPSAGENT_GOOGLE_CHAT_URL",
       "channels.webhook": "OPSAGENT_WEBHOOK_URL", "advanced.language": "OPSAGENT_LANGUAGE"}


def _get(cfg, dotted):
    a, _, b = dotted.partition(".")
    return cfg[a][b] if b else cfg[a]


def _set(cfg, dotted, value):
    a, _, b = dotted.partition(".")
    if b:
        cfg[a][b] = value
    else:
        cfg[a] = value


class Config:
    """Defaults < data/config.json < environment. Environment values are locked in the settings page."""

    def __init__(self, data_dir, environ=None):
        self.path = Path(data_dir) / "config.json"
        self.environ = os.environ if environ is None else environ
        self.lock = threading.Lock()

    def load(self):
        cfg = json.loads(json.dumps(DEFAULTS))
        if self.path.exists():
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            for k, v in saved.items():
                if isinstance(cfg.get(k), dict) and isinstance(v, dict):
                    cfg[k].update({kk: str(vv) for kk, vv in v.items() if kk in cfg[k]})
                elif k in cfg and not isinstance(cfg[k], dict):
                    cfg[k] = str(v)
        for key, env in ENV.items():
            if self.environ.get(env):
                _set(cfg, key, self.environ[env])
        return cfg

    def locked(self):
        return {k for k, env in ENV.items() if self.environ.get(env)}

    def save(self, form):
        """form: {dotted key: value}. Empty secret = keep the current one."""
        with self.lock:
            current = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
            merged = json.loads(json.dumps(DEFAULTS))
            for k, v in current.items():
                if isinstance(merged.get(k), dict) and isinstance(v, dict):
                    merged[k].update(v)
                elif k in merged:
                    merged[k] = v
            for key, value in form.items():
                if key in self.locked() or (key in SECRET_KEYS and not value):
                    continue
                try:
                    _get(merged, key)
                except KeyError:
                    continue
                _set(merged, key, value.strip())
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # holds tokens: owner only
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(merged, f, indent=2)
            os.replace(tmp, self.path)


def core_config(cfg):
    """The add-on engine's configuration shape (run_investigation)."""
    ai = cfg["ai"]
    accounts = {}
    if ai["provider"] != "ai_toolkit" or ai["model"]:
        accounts["server"] = {k: ai[k] for k in ("provider", "model", "api_key", "base_url", "region") if ai[k]}
    return {"accounts": accounts, "observability": {**cfg["observability"], "use_sim": "1"},
            "advanced": {**cfg["advanced"], "report_index": "main"}}


def proxies(cfg):
    return {"http": cfg["proxy"], "https": cfg["proxy"]} if cfg["proxy"] else None


# --- alerts --------------------------------------------------------------------------------
def parse_alert(body):
    """('splunk', settings, first_row) for a Splunk webhook, ('report', report) for an add-on report."""
    if not isinstance(body, dict):
        raise ValueError("JSON object expected")
    if body.get("sender") == core.USER_AGENT or isinstance(body.get("findings"), dict) \
            or (isinstance(body.get("alert"), dict) and "error" in body):
        return ("report", body)
    if body.get("search_name") and body.get("sid"):
        settings = {k: str(body.get(k) or "") for k in ("search_name", "sid", "app", "owner", "results_link")}
        row = body.get("result") if isinstance(body.get("result"), dict) else {}
        return ("splunk", settings, {k: core.clip(v, 2000) for k, v in row.items() if v not in (None, "")})
    raise ValueError("neither a Splunk webhook (sid, search_name) nor an Ops Agent AI report")


def alert_rows(splunk, sid, first_row):
    """All results of the alert job (20 at most), else the one result the webhook carries."""
    try:
        res = splunk.get_json(f"/services/search/jobs/{quote(sid, safe='')}/results", count=20)
        rows = [{k: core.clip(v, 2000) for k, v in r.items() if not k.startswith("__mv_") and v not in (None, "")}
                for r in res.get("results", [])]
        if rows:
            return rows
    except Exception as e:  # noqa: BLE001 — job expired or not readable with this token
        LOG.info("results of %s unavailable (%s): using the webhook result", sid, str(e)[:200])
    return [first_row] if first_row else []


class Store:
    """One JSON file per investigation."""

    def __init__(self, data_dir):
        self.dir = Path(data_dir) / "reports"
        self.dir.mkdir(parents=True, exist_ok=True)

    def save(self, item):
        p = self.dir / f"{item['id']}.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(item, ensure_ascii=False, default=str), encoding="utf-8")
        os.replace(tmp, p)

    def get(self, rid):
        if not re.fullmatch(r"[0-9a-f]{32}", rid or ""):
            return None
        p = self.dir / f"{rid}.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def all(self, limit=500):
        items = []
        for p in sorted(self.dir.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:limit]:
            try:
                items.append(json.loads(p.read_text(encoding="utf-8")))
            except ValueError:
                continue
        return items

    def has_sid(self, sid):
        return any(i.get("sid") == sid for i in self.all())


class Engine:
    def __init__(self, config, store, data_dir, investigate=None, deliver=None):
        self.config, self.store = config, store
        self.state_dir = str(Path(data_dir) / "state")
        cfg = config.load()
        self.pool = ThreadPoolExecutor(max_workers=core.to_int(cfg["advanced"].get("workers"), 2, 1, 16))
        self.inflight, self.lock = set(), threading.Lock()
        self.investigate = investigate or self._investigate
        self.deliver = deliver or core.deliver

    def submit(self, parsed):
        now = time.time()
        if parsed[0] == "report":
            rep = parsed[1]
            a = rep.get("alert") or {}
            item = {"id": uuid.uuid4().hex, "received": now, "source": "add-on", "status": "done",
                    "alert_name": a.get("name", ""), "app": a.get("app", ""), "sid": a.get("sid", ""),
                    "report": rep, "deliveries": {}}
            self.store.save(item)
            return item
        _, settings, row = parsed
        with self.lock:
            if settings["sid"] in self.inflight or self.store.has_sid(settings["sid"]):
                return None  # Splunk retries or several actions of one alert: one investigation per job
            self.inflight.add(settings["sid"])
        item = {"id": uuid.uuid4().hex, "received": now, "source": "splunk", "status": "running",
                "alert_name": settings["search_name"], "app": settings["app"], "sid": settings["sid"],
                "report": None, "deliveries": {}}
        self.store.save(item)
        self.pool.submit(self._run, item, settings, row)
        return item

    def _investigate(self, cfg, settings, row):
        if not cfg["splunk_url"] or not cfg["splunk_token"]:
            raise RuntimeError("Splunk URL and token are not configured (Settings)")
        url, prox = cfg["splunk_url"].rstrip("/"), proxies(cfg)
        splunk = core.Splunk(url, bearer=cfg["splunk_token"])
        settings = {**settings, "server_uri": url}
        rows = alert_rows(splunk, settings["sid"], row)
        rep = core.run_investigation(settings, rows, splunk, core_config(cfg),
                                     lambda token: core.Splunk(url, bearer=token), proxies=prox,
                                     state_dir=self.state_dir, log=LOG.debug)
        rep["servicenow"] = core.servicenow_enrich(splunk, settings, rows, rep)
        return rep, splunk

    def _run(self, item, settings, row):
        cfg = self.config.load()
        try:
            rep, splunk = self.investigate(cfg, settings, row)
            item["report"], item["status"] = rep, ("error" if rep.get("error") else "done")
            for channel, target in cfg["channels"].items():
                if not target:
                    continue
                params = {"to": target, "subject_prefix": "[Ops Agent AI]"} if channel == "email" else {"url": target}
                try:
                    self.deliver(channel, params, rep, splunk, proxies(cfg))
                    item["deliveries"][channel] = "ok"
                except Exception as e:  # noqa: BLE001 — one channel failing must not stop the others
                    item["deliveries"][channel] = f"error: {str(e)[:300]}"
        except Exception as e:  # noqa: BLE001
            LOG.exception("investigation of %s failed", settings.get("sid"))
            item["status"], item["report"] = "error", {"error": str(e)[:1000], "alert": {"name": settings["search_name"]}}
        finally:
            item["finished"] = time.time()
            self.store.save(item)
            with self.lock:
                self.inflight.discard(settings["sid"])


# --- users -----------------------------------------------------------------------------------
class Sessions:
    def __init__(self):
        self.items, self.lock = {}, threading.Lock()

    def create(self, user, roles, client):
        sid = secrets.token_urlsafe(32)
        with self.lock:
            self.items[sid] = {"user": user, "roles": roles, "client": client, "csrf": secrets.token_urlsafe(24),
                               "expires": time.time() + SESSION_TTL, "visible": None, "visible_at": 0}
        return sid

    def get(self, sid):
        with self.lock:
            s = self.items.get(sid or "")
            if s and s["expires"] < time.time():
                self.items.pop(sid, None)
                return None
            return s

    def drop(self, sid):
        with self.lock:
            self.items.pop(sid or "", None)


def splunk_login(cfg, token="", username="", password=""):
    """(username, roles, client) checked against Splunk, or raises. The password is never stored."""
    url = cfg["splunk_url"].rstrip("/")
    if not url:
        raise RuntimeError("Le serveur n'est pas encore configuré (URL Splunk).")
    if not token:
        r = requests.post(url + "/services/auth/login", data={"username": username, "password": password,
                                                              "output_mode": "json"},
                          proxies=proxies(cfg), timeout=20)
        if r.status_code != 200:
            raise RuntimeError("Identifiants refusés par Splunk.")
        client = core.Splunk(url, session_key=r.json()["sessionKey"])
    else:
        client = core.Splunk(url, bearer=token)
    try:
        user, roles = core.current_identity(client)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError("Token refusé par Splunk.") from e
    return user, roles, client


def visible_alerts(session):
    """{(app, name)} of the saved searches this user's own Splunk access can read; cached a few minutes."""
    if session["visible"] is None or time.time() - session["visible_at"] > VISIBILITY_TTL:
        try:
            entries = session["client"].get_json("/servicesNS/-/-/saved/searches", count=0, f="title")["entry"]
            session["visible"] = {(e.get("acl", {}).get("app", ""), e["name"]) for e in entries}
        except Exception as e:  # noqa: BLE001 — no answer from Splunk: show nothing rather than everything
            LOG.warning("saved searches of %s unreadable: %s", session["user"], str(e)[:200])
            session["visible"] = set()
        session["visible_at"] = time.time()
    return session["visible"]


def is_admin(cfg, session):
    wanted = {r.strip().lower() for r in cfg["admin_roles"].split(",") if r.strip()}
    return bool(wanted & {r.lower() for r in session["roles"]})


def can_see(cfg, session, item):
    if is_admin(cfg, session):
        return True
    names = visible_alerts(session)
    return (item.get("app", ""), item.get("alert_name", "")) in names or \
        any(n == item.get("alert_name") for _, n in names) and not item.get("app")


# --- pages -------------------------------------------------------------------------------------
CSS = """
:root{--ink:#0f1720;--ink2:#4b5563;--ink3:#6b7280;--line:#e5e7eb;--soft:#f6f7f9;--brand:#2f8f3a;--bg:#ecf8ec;--red:#b42318;--rbg:#fef3f2;--amb:#b45309;--abg:#fff7ed}
*{box-sizing:border-box}body{margin:0;background:var(--soft);color:var(--ink);font:15px/1.55 Inter,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
a{color:#1f6feb;text-decoration:none}a:hover{text-decoration:underline}
.bar{background:#fff;border-bottom:1px solid var(--line)}.bar .in{max-width:1180px;margin:0 auto;padding:0 24px;height:60px;display:flex;align-items:center;gap:22px}
.brand{font-weight:700;color:var(--ink)}.bar nav{margin-left:auto;display:flex;gap:18px;align-items:center;font-size:14px}.bar nav a{color:var(--ink2)}
main{max-width:1180px;margin:0 auto;padding:28px 24px 60px}h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:26px 0 10px}.sub{color:var(--ink2);margin:0 0 22px}
.card{background:#fff;border:1px solid var(--line);border-radius:12px;padding:20px;box-shadow:0 1px 2px rgba(16,24,40,.05)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:11px 14px;border-top:1px solid var(--line);vertical-align:top;font-size:14px}tr:first-child th{border-top:0;background:#fbfcfd;color:var(--ink3);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;background:#eef2f6;color:var(--ink2)}
.pill.done{background:var(--bg);color:var(--brand)}.pill.error{background:var(--rbg);color:var(--red)}.pill.running{background:var(--abg);color:var(--amb)}
label{display:block;font-weight:600;font-size:13px;margin:14px 0 4px}input,select{width:100%;padding:9px 11px;border:1px solid #d0d5dd;border-radius:8px;font:inherit;background:#fff}
input[disabled]{background:#f2f4f7;color:var(--ink3)}.hint{color:var(--ink3);font-size:12px;margin-top:3px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}button,.btn{display:inline-block;background:var(--brand);color:#fff;border:0;border-radius:8px;padding:10px 18px;font:600 14px Inter,sans-serif;cursor:pointer}
button.ghost{background:#fff;color:var(--ink);border:1px solid var(--line)}.msg{padding:12px 14px;border-radius:8px;margin:0 0 18px}.msg.ok{background:var(--bg);color:var(--brand)}.msg.ko{background:var(--rbg);color:var(--red)}
pre{white-space:pre-wrap;background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:12px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace}
.login{max-width:420px;margin:60px auto}.kv{display:grid;grid-template-columns:180px 1fr;gap:6px 14px;font-size:14px}.kv b{color:var(--ink3);font-weight:600}
ul{margin:6px 0 0;padding-left:20px}@media(max-width:800px){.grid{grid-template-columns:1fr}.kv{grid-template-columns:1fr}}
"""


def e(v):
    return html.escape(str(v if v is not None else ""))


def page(title, body, session=None, admin=False):
    nav = ""
    if session:
        nav = (f'<nav><a href="/">Investigations</a>{"<a href=/settings>Paramètres</a>" if admin else ""}'
               f'<span style="color:var(--ink3)">{e(session["user"])}</span>'
               f'<form method=post action=/logout style=margin:0><input type=hidden name=csrf value="{e(session["csrf"])}">'
               f'<button class=ghost style="padding:6px 12px">Déconnexion</button></form></nav>')
    return (f"<!DOCTYPE html><html lang=fr><head><meta charset=utf-8><meta name=viewport content='width=device-width,"
            f"initial-scale=1'><title>{e(title)} · Ops Agent AI</title><style>{CSS}</style></head><body>"
            f"<div class=bar><div class=in><span class=brand>🔎 Ops Agent AI</span>{nav}</div></div>"
            f"<main>{body}</main></body></html>")


def fmt_time(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else ""


def list_page(items):
    if not items:
        return ("<h1>Investigations</h1><p class=sub>Aucune investigation visible pour l'instant. Elles apparaissent ici "
                "dès qu'une alerte Splunk à laquelle vous avez accès est envoyée au serveur.</p>")
    rows = []
    for i in items:
        f = (i.get("report") or {}).get("findings") or {}
        rows.append(f"<tr><td>{e(fmt_time(i.get('received')))}</td><td><a href='/r/{e(i['id'])}'>{e(i.get('alert_name'))}</a>"
                    f"<div class=hint>{e(i.get('app'))}</div></td><td><span class='pill {e(i.get('status'))}'>{e(i.get('status'))}</span></td>"
                    f"<td>{e(f.get('confidence', '—'))}{' %' if f.get('confidence') is not None else ''}</td>"
                    f"<td>{e(core.clip(f.get('summary') or (i.get('report') or {}).get('error') or '', 180))}</td>"
                    f"<td>{e(i.get('source'))}</td></tr>")
    return ("<h1>Investigations</h1><p class=sub>Alertes que votre compte Splunk peut lire, les plus récentes d'abord.</p>"
            "<table><tr><th>Reçue</th><th>Alerte</th><th>Statut</th><th>Confiance</th><th>Résumé</th><th>Source</th></tr>"
            + "".join(rows) + "</table>")


def detail_page(item, admin):
    rep = item.get("report") or {}
    f = rep.get("findings") or {}
    out = [f"<p><a href=/>← Investigations</a></p><h1>{e(item.get('alert_name'))}</h1>",
           f"<p class=sub><span class='pill {e(item.get('status'))}'>{e(item.get('status'))}</span> · reçue le "
           f"{e(fmt_time(item.get('received')))} · app {e(item.get('app'))} · sid {e(item.get('sid'))}</p>"]
    if item.get("status") == "running":
        out.append("<div class='msg ok'>Investigation en cours (1 à 5 minutes). Rechargez la page.</div>")
    if rep.get("error"):
        out.append(f"<div class='msg ko'>{e(rep['error'])}</div>")
    if f:
        out.append(f"<div class=card><div class=kv><b>Confiance</b><span>{e(f.get('confidence'))} % · "
                   f"{e(core.verification(rep))}</span><b>Enquête menée avec</b><span>{e(rep.get('identity'))}</span>"
                   f"<b>Modèle</b><span>{e(rep.get('model'))}</span><b>Sources</b><span>{e(', '.join(rep.get('sources') or []))}</span>"
                   + (f"<b>ServiceNow</b><span>{e(core.snow_line(rep))}</span>" if core.snow_line(rep) else "")
                   + "</div></div>")
        out.append(f"<h2>Résumé</h2><p>{e(f.get('summary'))}</p><h2>Cause racine</h2><p>{e(f.get('root_cause'))}</p>")
        if rep.get("alert_issues"):
            out.append("<h2>Problèmes dans la recherche de l'alerte</h2><ul>"
                       + "".join(f"<li>{e(x)}</li>" for x in rep["alert_issues"]) + "</ul>")
        out.append("<h2>Preuves</h2><ul>" + "".join(f"<li>{e(core.evidence_line(x)[2:])}</li>"
                                                     for x in f.get("evidence", [])) + "</ul>")
        out.append("<h2>Actions recommandées</h2><ul>" + "".join(
            f"<li>{e(core.RISK.get(x.get('risk'), '•'))} {e(x.get('action'))}</li>"
            for x in f.get("recommended_actions", [])) + "</ul>")
        if f.get("missing"):
            out.append(f"<p class=hint>⚠ {e(f['missing'])}</p>")
    if item.get("deliveries"):
        out.append("<h2>Envois</h2><ul>" + "".join(f"<li>{e(k)} : {e(v)}</li>" for k, v in item["deliveries"].items())
                   + "</ul>")
    link = (rep.get("alert") or {}).get("results_link")
    if link and link.startswith("https://"):
        out.append(f"<p><a href='{e(link)}' target=_blank rel=noopener>Ouvrir les résultats dans Splunk</a></p>")
    if admin:
        out.append(f"<h2>Rapport brut</h2><pre>{e(json.dumps(rep, ensure_ascii=False, indent=2, default=str))}</pre>")
    return "".join(out)


def field(cfg, locked, key, label, hint="", secret=False, kind="text", options=None):
    value = _get(cfg, key)
    dis = " disabled" if key in locked else ""
    note = " (fixé par variable d'environnement)" if key in locked else ""
    if options:
        opts = "".join(f"<option value='{e(k)}'{' selected' if k == value else ''}>{e(v)}</option>" for k, v in options.items())
        ctl = f"<select name='{e(key)}'{dis}>{opts}</select>"
    elif secret:
        ph = "••••••• défini — laisser vide pour garder" if value else "non défini"
        ctl = f"<input type=password name='{e(key)}' placeholder='{e(ph)}' autocomplete=new-password{dis}>"
    else:
        ctl = f"<input type={kind} name='{e(key)}' value='{e(value)}'{dis}>"
    return f"<div><label>{e(label)}{e(note)}</label>{ctl}" + (f"<div class=hint>{e(hint)}</div>" if hint else "") + "</div>"


def settings_page(cfg, locked, session, msg=None):
    base = cfg["public_url"].rstrip("/") or "https://<ce-serveur>"
    hook = f"{base}/api/alerts?token=<jeton d'entrée>"
    m = f"<div class='msg {'ok' if msg[0] else 'ko'}'>{e(msg[1])}</div>" if msg else ""
    f = lambda *a, **k: field(cfg, locked, *a, **k)  # noqa: E731
    return f"""<h1>Paramètres</h1><p class=sub>Réservé aux rôles {e(cfg['admin_roles'])}. Les secrets ne sont jamais réaffichés.</p>{m}
<form method=post action=/settings><input type=hidden name=csrf value="{e(session['csrf'])}">
<div class=grid><div class=card><h2 style=margin-top:0>Splunk</h2>
{f("splunk_url", "URL de l'API Splunk (port de gestion)", "Ex. https://ma-stack.splunkcloud.com:8089")}
{f("splunk_token", "Token Splunk du serveur", "Token d'authentification (Paramètres › Tokens). Ses rôles limitent ce que l'agent peut chercher.", secret=True)}
{f("ingest_token", "Jeton d'entrée des alertes", "Secret que Splunk ajoute à l'URL du webhook. Générez une valeur longue et aléatoire.", secret=True)}
{f("public_url", "URL publique de ce serveur", "Pour afficher l'URL de webhook à mettre dans Splunk.")}
{f("admin_roles", "Rôles Splunk administrateurs de ce serveur", "Séparés par des virgules.")}
</div><div class=card><h2 style=margin-top:0>Modèle IA</h2>
{f("ai.provider", "Fournisseur", options=PROVIDERS)}
{f("ai.model", "Modèle", "Ex. claude-sonnet-4-5, gpt-4.1, deployment Azure, ID Bedrock. Pour Splunk AI Toolkit : vide = modèle par défaut.")}
{f("ai.api_key", "Clé API", "Inutile avec Splunk AI Toolkit.", secret=True)}
{f("ai.base_url", "URL de base", "Obligatoire pour Compatible OpenAI (ex. https://mon-azure.openai.azure.com/openai/deployments/x).")}
{f("ai.region", "Région (Bedrock)")}
</div><div class=card><h2 style=margin-top:0>Destinations des comptes rendus</h2>
{f("channels.teams", CHANNELS["teams"])}{f("channels.email", CHANNELS["email"], "Envoyé par la configuration e-mail de Splunk.")}
{f("channels.slack", CHANNELS["slack"])}{f("channels.google_chat", CHANNELS["google_chat"])}{f("channels.webhook", CHANNELS["webhook"])}
</div><div class=card><h2 style=margin-top:0>Observability, réseau, limites</h2>
{f("observability.access_token", "Token Splunk Observability (optionnel)", "Sinon, l'add-on Infrastructure Monitoring de Splunk est utilisé s'il est installé.", secret=True)}
{f("observability.realm", "Realm O11y", "Vide = détection automatique.")}
{f("proxy", "Proxy HTTPS sortant", "Ex. http://proxy.interne:3128")}
<div class=grid>{f("advanced.language", "Langue", options={"fr": "Français", "en": "English"})}{f("advanced.max_seconds", "Durée max (s)", kind="number")}</div>
<div class=grid>{f("advanced.max_steps", "Étapes IA max", kind="number")}{f("advanced.max_per_hour", "Investigations / heure max", kind="number")}</div>
</div></div>
<p style="margin-top:22px"><button>Enregistrer</button> <button class=ghost formaction=/settings/test>Tester Splunk et le modèle</button></p></form>
<h2>Brancher Splunk</h2><div class=card><p style=margin-top:0>Dans l'alerte Splunk, ajoutez l'action <b>Webhook</b> (ou <b>Ops Agent AI → Webhook</b> de l'add-on) avec l'URL :</p>
<pre>{e(hook)}</pre><p class=hint>Splunk Cloud : l'URL doit être dans la liste d'autorisation des webhooks (Paramètres du serveur › Webhook allow list).</p></div>"""


def login_page(error=None):
    m = f"<div class='msg ko'>{e(error)}</div>" if error else ""
    return f"""<div class=login><div class=card><h1>Connexion</h1><p class=sub>Avec votre compte Splunk : vous ne verrez que les alertes auxquelles il a accès.</p>{m}
<form method=post action=/login><label>Token Splunk</label><input type=password name=token autocomplete=off>
<div class=hint>Splunk › Paramètres › Tokens. Obligatoire pour les comptes SSO / SAML.</div>
<p class=hint style="text-align:center;margin:16px 0">ou</p><label>Utilisateur</label><input name=username autocomplete=username>
<label>Mot de passe</label><input type=password name=password autocomplete=current-password>
<p style=margin-top:18px><button style=width:100%>Se connecter</button></p></form></div></div>"""


# --- HTTP ---------------------------------------------------------------------------------------
class App:
    def __init__(self, data_dir, environ=None, investigate=None, deliver=None, login=splunk_login):
        self.config = Config(data_dir, environ)
        self.store = Store(data_dir)
        self.engine = Engine(self.config, self.store, data_dir, investigate, deliver)
        self.sessions = Sessions()
        self.login = login

    def handler(self):
        app = self

        class Handler(BaseHTTPRequestHandler):
            server_version = f"OpsAgentAI/{VERSION}"

            def log_message(self, fmt, *args):
                LOG.info("%s %s", self.address_string(), fmt % args)

            # helpers
            def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
                data = body.encode("utf-8") if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def json(self, code, obj):
                self.send(code, json.dumps(obj), "application/json")

            def redirect(self, to, headers=None):
                self.send(303, "", headers={"Location": to, **(headers or {})})

            def body(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n > MAX_BODY:
                    raise ValueError("payload too large")
                return self.rfile.read(n)

            def form(self):
                return {k: v[0] for k, v in parse_qs(self.body().decode("utf-8"), keep_blank_values=True).items()}

            def session(self):
                c = SimpleCookie(self.headers.get("Cookie") or "")
                return app.sessions.get(c["opsagent"].value if "opsagent" in c else None), \
                    (c["opsagent"].value if "opsagent" in c else None)

            def cookie(self, value, max_age):
                secure = "; Secure" if isinstance(self.connection, ssl.SSLSocket) or \
                    self.headers.get("X-Forwarded-Proto") == "https" else ""
                return f"opsagent={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

            # routes
            def do_GET(self):  # noqa: N802
                path = urlparse(self.path).path
                if path == "/healthz":
                    return self.json(200, {"ok": True, "version": VERSION})
                if path == "/login":
                    return self.send(200, page("Connexion", login_page()))
                s, _ = self.session()
                if not s:
                    return self.redirect("/login")
                cfg = app.config.load()
                admin = is_admin(cfg, s)
                if path == "/":
                    items = [i for i in app.store.all() if can_see(cfg, s, i)]
                    return self.send(200, page("Investigations", list_page(items), s, admin))
                if path.startswith("/r/"):
                    item = app.store.get(path[3:])
                    if not item or not can_see(cfg, s, item):
                        return self.send(404, page("Introuvable", "<h1>Investigation introuvable</h1>", s, admin))
                    return self.send(200, page(item.get("alert_name", ""), detail_page(item, admin), s, admin))
                if path == "/settings" and admin:
                    return self.send(200, page("Paramètres", settings_page(cfg, app.config.locked(), s), s, admin))
                return self.send(404, page("Introuvable", "<h1>Page introuvable</h1>", s, admin))

            def do_POST(self):  # noqa: N802
                path = urlparse(self.path).path
                try:
                    if path == "/api/alerts":
                        return self.ingest()
                    if path == "/login":
                        f = self.form()
                        try:
                            user, roles, client = app.login(app.config.load(), f.get("token", "").strip(),
                                                            f.get("username", "").strip(), f.get("password", ""))
                        except Exception as ex:  # noqa: BLE001
                            return self.send(401, page("Connexion", login_page(str(ex)[:200])))
                        sid = app.sessions.create(user, roles, client)
                        return self.redirect("/", {"Set-Cookie": self.cookie(sid, SESSION_TTL)})
                    s, sid = self.session()
                    if not s:
                        return self.redirect("/login")
                    f = self.form()
                    if not hmac.compare_digest(f.get("csrf", ""), s["csrf"]):
                        return self.send(403, page("Refusé", "<h1>Requête refusée</h1>", s))
                    if path == "/logout":
                        app.sessions.drop(sid)
                        return self.redirect("/login", {"Set-Cookie": self.cookie("", 0)})
                    cfg = app.config.load()
                    if path in ("/settings", "/settings/test") and is_admin(cfg, s):
                        values = {k: v for k, v in f.items() if k != "csrf"}
                        if path == "/settings":
                            app.config.save(values)
                            msg = (True, "Paramètres enregistrés.")
                        else:
                            msg = test_connection(app.config.load())
                        return self.send(200, page("Paramètres", settings_page(app.config.load(), app.config.locked(), s, msg),
                                                   s, True))
                    return self.send(404, page("Introuvable", "<h1>Page introuvable</h1>", s))
                except ValueError as ex:
                    return self.json(400, {"error": str(ex)})

            def ingest(self):
                cfg = app.config.load()
                expected = cfg["ingest_token"]
                given = (parse_qs(urlparse(self.path).query).get("token") or [""])[0] or \
                    (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
                if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
                    return self.json(401, {"error": "invalid or missing ingest token"})
                try:
                    parsed = parse_alert(json.loads(self.body() or b"{}"))
                except ValueError as ex:
                    return self.json(400, {"error": str(ex)})
                item = app.engine.submit(parsed)
                if item is None:
                    return self.json(200, {"status": "duplicate"})
                return self.json(202, {"status": item["status"], "id": item["id"]})

        return Handler


def test_connection(cfg):
    try:
        if not cfg["splunk_url"] or not cfg["splunk_token"]:
            return (False, "URL et token Splunk requis.")
        splunk = core.Splunk(cfg["splunk_url"].rstrip("/"), bearer=cfg["splunk_token"])
        user, roles = core.current_identity(splunk)
        apps = core.installed_apps(splunk)
        _, label = core.choose_llm(core_config(cfg)["accounts"], "", apps, splunk, proxies(cfg))
        return (True, f"Splunk OK : connecté en tant que {user} (rôles {', '.join(roles)}). Modèle : {label}.")
    except Exception as ex:  # noqa: BLE001
        return (False, f"Échec : {str(ex)[:300]}")


def main():
    logging.basicConfig(level=os.environ.get("OPSAGENT_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    data = os.environ.get("OPSAGENT_DATA", str(HERE.parent / "data"))
    app = App(data)
    host, port = os.environ.get("OPSAGENT_HOST", "0.0.0.0"), int(os.environ.get("OPSAGENT_PORT", "8080"))
    httpd = ThreadingHTTPServer((host, port), app.handler())
    cert, key = os.environ.get("OPSAGENT_TLS_CERT"), os.environ.get("OPSAGENT_TLS_KEY")
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    if not app.config.load()["ingest_token"]:
        LOG.warning("No ingest token yet: alerts are refused until one is set (Settings or OPSAGENT_INGEST_TOKEN).")
    LOG.info("Ops Agent AI server %s listening on %s://%s:%s (data in %s)", VERSION, "https" if cert else "http",
             host, port, data)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
