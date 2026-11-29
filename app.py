"""Local PyHunter web application, authentication, analysis, and exports."""

import io
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from pyhunter.pipeline import run_full_pipeline
from pyhunter.reporting.csv_exporter import render_csv_report
from pyhunter.reporting.html_report import render_html_report
from pyhunter.reporting.json_exporter import build_report

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"
SAMPLES = ROOT / "data" / "samples"
DATABASE = ROOT / "data" / "pyhunter_users.sqlite3"
ALLOWED = {"pcap": {"pcap", "pcapng"}, "authlog": {"log", "txt"}, "evtx": {"evtx"}, "ioc": {"json"}}
SAMPLE_FILES = {"pcap": "sample.pcap", "authlog": "simulation_auth.log", "evtx": "Security.evtx"}
SAMPLE_CATALOG = [
    {"slug": "network-scan", "filename": "sample.pcap", "title": "Port scan capture", "format": "PCAP", "category": "Network", "description": "Synthetic connections across ten TCP ports; useful for checking the port scan rule."},
    {"slug": "auth-baseline", "filename": "auth.log", "title": "Basic SSH activity", "format": "LOG", "category": "Linux authentication", "description": "A small mix of failed and successful SSH sign-ins for parser exploration."},
    {"slug": "auth-bruteforce", "filename": "simulation_auth.log", "title": "SSH brute-force burst", "format": "LOG", "category": "Linux authentication", "description": "Repeated SSH failures from a test IOC address; expected to trigger an alert with the default feed."},
    {"slug": "auth-mixed", "filename": "sample_auth_mixed.log", "title": "Mixed sign-in activity", "format": "LOG", "category": "Linux authentication", "description": "A couple of failures mixed with successful sign-ins; below the brute-force threshold."},
    {"slug": "auth-distributed", "filename": "sample_auth_distributed.log", "title": "Distributed login attempts", "format": "LOG", "category": "Linux authentication", "description": "Several source IPs with a small number of attempts each."},
    {"slug": "auth-ioc-match", "filename": "sample_auth_ioc_match.log", "title": "IOC-linked SSH burst", "format": "LOG", "category": "Linux authentication", "description": "Repeated SSH failures from 203.0.113.77; pair with the sample IOC JSON feed."},
    {"slug": "ioc-feed", "filename": "sample_iocs.json", "title": "Sample IOC feed", "format": "JSON", "category": "Threat intelligence", "description": "Synthetic test indicator for 203.0.113.77. Select as the custom feed when analyzing the matching SSH log."},
    {"slug": "windows-auth", "filename": "Security.evtx", "title": "Windows Security events", "format": "EVTX", "category": "Windows authentication", "description": "Windows Security sample containing failed logon events for parser and rule testing."},
]

app = Flask(__name__)
app.secret_key = os.environ.get("PYHUNTER_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("PYHUNTER_COOKIE_SECURE", "0") == "1"


def _db():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL)")
    connection.commit()
    return connection


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def _save_upload(storage, kind, workdir):
    if not storage or not storage.filename:
        return None
    filename = secure_filename(storage.filename)
    suffix = Path(filename).suffix.lower().lstrip(".")
    if suffix not in ALLOWED[kind]:
        raise ValueError(f"Unsupported {kind} file type: .{suffix or '(none)'}")
    target = workdir / f"{kind}_{filename}"
    storage.save(target)
    return target


def _save_results(results):
    report_id = uuid.uuid4().hex[:12]
    results["_owner_user_id"] = session.get("user_id")
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / f"web_{report_id}.json").write_text(json.dumps(results, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return report_id


def _summary(results):
    alerts = results.get("alerts", [])
    summary = results.get("summary", {})
    return {**summary,
        "high_risk_alerts": sum(a.get("severity", "").lower() in {"high", "critical"} for a in alerts),
        "source_count": len({e.get("source_type") for e in results.get("events", [])}),
    }


@app.context_processor
def inject_user():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"current_user": session.get("username"), "csrf_token": session["csrf_token"]}


@app.before_request
def validate_csrf():
    if request.method == "POST":
        expected = session.get("csrf_token")
        if not expected or not secrets.compare_digest(expected, request.form.get("csrf_token", "")):
            abort(400, description="Invalid or missing CSRF token")


@app.after_request
def add_theme_script(response):
    if response.mimetype == "text/html" and not response.is_streamed:
        page = response.get_data(as_text=True)
        if "theme.js" not in page and "</body>" in page:
            script = f'<script src="{url_for("static", filename="theme.js")}"></script>'
            response.set_data(page.replace("</body>", script + "</body>"))
    return response


@app.get("/register")
def register():
    if session.get("user_id"):
        return redirect(url_for("welcome"))
    return render_template("register.html")


@app.post("/register")
def create_account():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if len(username) < 3 or len(username) > 32 or not username.replace("_", "").replace("-", "").isalnum():
        flash("Username must be 3–32 letters, numbers, underscores, or hyphens.", "error")
        return render_template("register.html"), 400
    if len(password) < 8:
        flash("Use a password with at least 8 characters.", "error")
        return render_template("register.html"), 400
    db = _db()
    try:
        cursor = db.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)", (username, generate_password_hash(password), datetime.now(timezone.utc).isoformat()))
        db.commit()
        session.clear()
        session.update(user_id=cursor.lastrowid, username=username)
        return redirect(url_for("welcome"))
    except sqlite3.IntegrityError:
        flash("That username is already registered.", "error")
        return render_template("register.html"), 400
    finally:
        db.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("welcome"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = _db()
        user = db.execute("SELECT id, username, password_hash FROM users WHERE username = ?", (username,)).fetchone()
        db.close()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.update(user_id=user["id"], username=user["username"])
            return redirect(url_for("welcome"))
        flash("Username or password is incorrect.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def welcome():
    return render_template("overview.html")


@app.get("/dashboard")
@login_required
def index():
    report_id = request.args.get("report", "")
    results = None
    if report_id and report_id.isalnum():
        report_path = REPORTS / f"web_{report_id}.json"
        if report_path.is_file():
            stored_results = json.loads(report_path.read_text(encoding="utf-8"))
            if stored_results.get("_owner_user_id") != session.get("user_id"):
                abort(404)
            results = build_report(stored_results)
    samples = {kind: (SAMPLES / name).is_file() for kind, name in SAMPLE_FILES.items()}
    return render_template("dashboard.html", results=results, summary=_summary(results) if results else None,
                           report_id=report_id, samples=samples)


def _run_paths(paths, feed_path=None, intelligence_mode="offline", authlog_year=None, authlog_timezone=None, evidence_names=None):
    return run_full_pipeline(
        pcap_path=str(paths.get("pcap")) if paths.get("pcap") else None,
        authlog_path=str(paths.get("authlog")) if paths.get("authlog") else None,
        evtx_path=str(paths.get("evtx")) if paths.get("evtx") else None,
        ioc_feed_path=str(feed_path or ROOT / "data" / "intelligence" / "iocs.json"),
        intelligence_mode=intelligence_mode,
        authlog_year=authlog_year,
        authlog_timezone=authlog_timezone,
        evidence_names=evidence_names,
    )


@app.post("/analyze")
@login_required
def analyze():
    try:
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(prefix="pyhunter-") as temp:
            workdir = Path(temp)
            paths = {kind: _save_upload(request.files.get(kind), kind, workdir) for kind in ALLOWED}
            evidence_names = {kind: secure_filename(request.files[kind].filename) for kind in ("pcap", "authlog", "evtx")
                              if request.files.get(kind) and request.files[kind].filename}
            if not any(paths.get(kind) for kind in ("pcap", "authlog", "evtx")):
                raise ValueError("Choose at least one evidence file, or use the sample simulation below.")
            mode = request.form.get("intelligence", "offline")
            if mode not in {"offline", "online"}:
                raise ValueError("Intelligence mode must be offline or online")
            year_text = request.form.get("authlog_year", "").strip()
            year = int(year_text) if year_text else None
            results = _run_paths(paths, paths.get("ioc"), mode, year, request.form.get("authlog_timezone") or None,
                                 evidence_names=evidence_names)
        return redirect(url_for("index", report=_save_results(results)))
    except Exception as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))


@app.post("/simulate")
@login_required
def simulate():
    selected = {kind: request.form.get(kind) == "on" for kind in SAMPLE_FILES}
    paths = {kind: SAMPLES / filename for kind, filename in SAMPLE_FILES.items() if selected[kind]}
    if not paths:
        flash("Select at least one sample source for the simulation.", "error")
        return redirect(url_for("index"))
    missing = [str(path.name) for path in paths.values() if not path.is_file()]
    if missing:
        flash("Sample file missing: " + ", ".join(missing), "error")
        return redirect(url_for("index"))
    try:
        # The bundled synthetic fixture is documented as a UTC 2026 lab case.
        results = _run_paths(paths, authlog_year=2026, authlog_timezone="UTC",
                             evidence_names={kind: path.name for kind, path in paths.items()})
        return redirect(url_for("index", report=_save_results(results)))
    except Exception as exc:
        flash(f"Simulation failed: {exc}", "error")
        return redirect(url_for("index"))


@app.get("/samples/<kind>")
@login_required
def download_sample(kind):
    catalog_item = next((item for item in SAMPLE_CATALOG if item["slug"] == kind), None)
    filename = SAMPLE_FILES.get(kind) or (catalog_item["filename"] if catalog_item else None)
    path = SAMPLES / filename if filename else None
    if not path or not path.is_file():
        abort(404)
    return send_file(path, as_attachment=True, download_name=filename)


@app.get("/samples")
@login_required
def sample_library():
    items = []
    for item in SAMPLE_CATALOG:
        path = SAMPLES / item["filename"]
        items.append({**item, "available": path.is_file(), "size": path.stat().st_size if path.is_file() else 0})
    return render_template("samples.html", samples=items)


@app.get("/reports")
@login_required
def report_history():
    REPORTS.mkdir(exist_ok=True)
    items = []
    for path in sorted(REPORTS.glob("web_*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        report_id = path.stem[4:]
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("_owner_user_id") != session.get("user_id"):
                continue
            items.append({"id": report_id, "date": datetime.fromtimestamp(path.stat().st_mtime).astimezone().strftime("%Y-%m-%d %H:%M"),
                          "events": len(data.get("events", [])), "alerts": len(data.get("alerts", []))})
        except (OSError, ValueError):
            continue
    return render_template("reports.html", reports=items)


@app.get("/report/<report_id>/<kind>")
@login_required
def download_report(report_id, kind):
    if not report_id.isalnum() or kind not in {"json", "csv", "html"}:
        abort(404)
    path = REPORTS / f"web_{report_id}.json"
    if not path.is_file():
        abort(404)
    results = json.loads(path.read_text(encoding="utf-8"))
    if results.get("_owner_user_id") != session.get("user_id"):
        abort(404)
    alerts = results.get("alerts", [])
    if kind == "json":
        exported = build_report(results)
        return send_file(io.BytesIO(json.dumps(exported, indent=2, ensure_ascii=False, default=str).encode("utf-8")), as_attachment=True, download_name=f"pyhunter-report-{report_id}.json", mimetype="application/json")
    if kind == "csv":
        return send_file(io.BytesIO(render_csv_report(results).encode("utf-8-sig")), as_attachment=True, download_name=f"pyhunter-alerts-{report_id}.csv", mimetype="text/csv")
    doc = render_html_report(results)
    return send_file(io.BytesIO(doc.encode("utf-8")), as_attachment=True, download_name=f"pyhunter-report-{report_id}.html", mimetype="text/html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
