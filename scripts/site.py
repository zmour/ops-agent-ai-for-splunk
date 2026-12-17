"""Static site for GitLab Pages: public/ = site + every package of the add-on and of the server (releases/, or the
CI build in dist/), with size, SHA-256 and release notes, + AppInspect report + documentation + interface screenshots."""
import hashlib
import html
import os
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = "TA-ops_agent_ai_for_splunk"
SERVER = "ops-agent-ai-server"
PUBLIC = ROOT / "public"


def version_key(v):
    return tuple(int(x) for x in v.split("."))


def release_notes(readme):
    """{version: notes} from the 'Release notes' part of the add-on README."""
    notes, current = {}, None
    for line in readme.split("Release notes", 1)[-1].splitlines():
        if re.fullmatch(r"\d+\.\d+\.\d+", line.strip()):
            current = line.strip()
            notes[current] = []
        elif current:
            notes[current].append(line)
    return {v: "\n".join(lines).strip() for v, lines in notes.items()}


def packages(prefix, exts):
    """{version: [paths, one per extension]}; a published package (releases/) wins over the CI build of the same
    version (dist/), so a version's files and SHA-256 never change once released."""
    found = {}
    for folder in ("dist", "releases"):
        for ext in exts:
            for p in sorted((ROOT / folder).glob(f"{prefix}-*{ext}")):
                version = p.name[len(prefix) + 1:-len(ext)]
                if re.fullmatch(r"\d+\.\d+\.\d+", version):
                    found.setdefault(version, {})[ext] = p
    return {v: [d[x] for x in exts if x in d]
            for v, d in sorted(found.items(), key=lambda kv: version_key(kv[0]), reverse=True)}


def published(path):
    try:
        out = subprocess.run(["git", "log", "-1", "--format=%cs", "--", str(path)], cwd=ROOT,
                             capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = ""
    return out or date.today().isoformat()


def row(version, paths, notes, latest):
    files, buttons = [], []
    for p in paths:
        data = p.read_bytes()
        files.append(f'<b>{p.name}</b> · {len(data) / 1024 / 1024:.1f} Mo'
                     f'<span class="sha">SHA-256 {hashlib.sha256(data).hexdigest()}</span>')
        ext = p.name[p.name.index(version) + len(version):]
        buttons.append(f'<a class="btn primary" href="{p.name}" download>{ext}</a>')
    badge = '<span class="badge">dernière</span>' if latest else ""
    note = (f'<details{" open" if latest else ""}><summary>Notes de version</summary>'
            f"<pre>{html.escape(notes)}</pre></details>") if notes else ""
    return (f'      <div class="dl-row{" latest" if latest else ""}">\n'
            f'        <div class="ver">{version}{badge}<small>{published(paths[0])}</small></div>\n'
            f'        <div class="file">{"<br>".join(files)}{note}</div>\n'
            f'        <div class="dl-btns">{"".join(buttons)}</div>\n'
            f"      </div>")


def main():
    version = (ROOT / APP / "VERSION").read_text().strip()
    build = re.search(r"^build = (\d+)", (ROOT / APP / "default/app.conf").read_text(), re.M).group(1)
    notes = release_notes((ROOT / APP / "README.txt").read_text())
    addon, server = packages(APP, [".tgz"]), packages(SERVER, [".tar.gz", ".zip"])
    assert version in addon, f"no add-on package for {version}: run scripts/build.sh first"
    assert version in server, f"no server package for {version}: run scripts/build_server.sh first"

    shutil.rmtree(PUBLIC, ignore_errors=True)
    PUBLIC.mkdir()
    for f in (ROOT / APP / "README.txt", ROOT / APP / "static/appIcon_2x.png", ROOT / APP / "static/appLogo_2x.png",
              *sorted((ROOT / "site").glob("*.png"))):
        shutil.copy(f, PUBLIC)
    for paths in [*addon.values(), *server.values()]:
        for p in paths:
            shutil.copy(p, PUBLIC)
    report = ROOT / "appinspect.json"
    shutil.copy(report, PUBLIC) if report.exists() else (PUBLIC / "appinspect.json").write_text('{"summary": "not run"}')

    page = (ROOT / "site/index.html").read_text()
    values = {
        "DOWNLOADS": "\n".join(row(v, p, notes.get(v, ""), v == version) for v, p in addon.items()),
        "SERVER_DOWNLOADS": "\n".join(row(v, p, "", v == version) for v, p in server.items()),
        "VERSION": version, "BUILD": build, "PACKAGE": f"{APP}-{version}.tgz",
        "SERVER_TGZ": f"{SERVER}-{version}.tar.gz", "SERVER_ZIP": f"{SERVER}-{version}.zip",
        "COMMIT": os.environ.get("CI_COMMIT_SHORT_SHA", "local"), "DATE": date.today().isoformat()}
    for key, value in values.items():
        page = page.replace("{{" + key + "}}", value)
    assert "{{" not in page, "unfilled placeholder in site/index.html"
    (PUBLIC / "index.html").write_text(page)
    print(f"public/ ready: add-on {', '.join(addon)}; server {', '.join(server)}")


if __name__ == "__main__":
    main()
