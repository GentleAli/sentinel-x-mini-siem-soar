#!/usr/bin/env python3
"""Mini-SIEM / SOAR dashboard (offline, single file)."""
import hmac
import ipaddress
import os
import secrets
import sqlite3
import subprocess
from contextlib import closing
from datetime import datetime

from flask import (Flask, Response, abort, flash, redirect,
                   render_template_string, request, url_for)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "incidents.db")
SOC_USER = os.environ.get("SOC_USER", "admin")
SOC_PASSWORD = os.environ.get("SOC_PASSWORD") or secrets.token_urlsafe(12)
CSRF_TOKEN = secrets.token_hex(32)

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)


def require_login():
    auth = request.authorization
    ok = (auth is not None
          and hmac.compare_digest((auth.username or "").encode(), SOC_USER.encode())
          and hmac.compare_digest((auth.password or "").encode(), SOC_PASSWORD.encode()))
    if not ok:
        return Response("Login required", 401,
                        {"WWW-Authenticate": 'Basic realm="Mini-SIEM"'})


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def load_data():
    data = {"incidents": [], "blocked": [], "total": 0, "sources": 0,
            "n_blocked": 0, "avg_score": 0, "error": None,
            "now": datetime.now().strftime("%H:%M:%S")}
    try:
        with closing(connect()) as db:
            data["incidents"] = db.execute(
                "SELECT * FROM incidents ORDER BY id DESC LIMIT 50").fetchall()
            data["blocked"] = db.execute(
                "SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()
            data["total"], data["sources"] = db.execute(
                "SELECT COUNT(*), COUNT(DISTINCT ip) FROM incidents").fetchone()
            data["n_blocked"], avg = db.execute(
                "SELECT COUNT(*), AVG(abuse_score) FROM blocked_ips").fetchone()
            data["avg_score"] = round(avg or 0)
    except sqlite3.Error as exc:
        data["error"] = f"Cannot read incidents.db: {exc}"
    return data


@app.template_filter("tone")
def tone(status):
    s = (status or "").lower()
    if any(k in s for k in ("block", "ban", "attack", "brute")):
        return "red"
    if any(k in s for k in ("fail", "invalid", "warn", "suspic")):
        return "amber"
    if any(k in s for k in ("success", "accept", "allow")):
        return "green"
    return "cyan"


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mini-SIEM | SOC Console</title>
<style>
:root{--bg:#07111f;--panel:#0d1b2e;--line:#1d3552;--text:#d7e7f7;--dim:#7f9ab8;
      --cyan:#29e0ff;--red:#ff4d6d;--amber:#ffb627;--green:#3ee6a0}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg) linear-gradient(rgba(41,224,255,.04) 1px,transparent 1px) 0 0/100% 32px;
     color:var(--text);font:14px/1.5 "Ubuntu",system-ui,sans-serif;padding:24px;min-height:100vh}
main{max-width:1280px;margin:auto}
header{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;
       border-bottom:2px solid var(--cyan);box-shadow:0 8px 18px -12px var(--cyan);padding-bottom:14px}
h1{font-size:26px;letter-spacing:.02em}
.live{color:var(--dim);align-self:center}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--green);
     box-shadow:0 0 10px var(--green);margin-right:8px}
.offline .dot{background:var(--red);box-shadow:0 0 10px var(--red)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:20px 0}
.kpi,section{background:var(--panel);border:1px solid var(--line);border-radius:6px}
.kpi{padding:16px 18px;border-left:4px solid var(--c)}
.kpi b{display:block;font:700 34px "Ubuntu Mono",monospace;color:var(--c);text-shadow:0 0 14px var(--c)}
.kpi span{color:var(--dim)}
section{margin-bottom:20px;overflow-x:auto}
h2{font-size:16px;padding:14px 18px;border-bottom:1px solid var(--line)}
table{width:100%;border-collapse:collapse;white-space:nowrap}
th,td{text-align:left;padding:10px 18px;border-bottom:1px solid var(--line)}
th{color:var(--dim);font-weight:500}
tbody tr:hover{background:rgba(41,224,255,.06)}
.mono{font-family:"Ubuntu Mono",monospace;font-size:15px}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;border:1px solid var(--c);
       color:var(--c);box-shadow:0 0 8px var(--c),inset 0 0 6px var(--c)}
.red{--c:var(--red)}.amber{--c:var(--amber)}.green{--c:var(--green)}.cyan{--c:var(--cyan)}
.bar{display:inline-block;width:90px;height:6px;background:var(--line);margin-right:10px;vertical-align:middle}
.bar i{display:block;height:100%;background:var(--c);box-shadow:0 0 8px var(--c)}
button{background:transparent;color:var(--cyan);border:1px solid var(--cyan);border-radius:4px;
       padding:5px 16px;font:inherit;cursor:pointer}
button:hover,button:focus-visible{background:var(--cyan);color:var(--bg);box-shadow:0 0 14px var(--cyan)}
.msg{margin-top:16px;padding:11px 16px;border:1px solid var(--c);color:var(--c);border-radius:4px}
.empty{padding:22px 18px;color:var(--dim)}
</style>
</head>
<body>
<main>
<header>
  <h1>Mini-SIEM security operations</h1>
  <div class="live" id="state"><span class="dot"></span><span id="label">Live, refreshes every 5 s</span></div>
</header>

{% for cat, m in get_flashed_messages(with_categories=true) %}
<div class="msg {{ cat }}">{{ m }}</div>
{% endfor %}

<div id="live">
{% if error %}<div class="msg red">{{ error }}</div>{% endif %}
<div class="kpis">
  <div class="kpi cyan"><b>{{ total }}</b><span>Total incidents</span></div>
  <div class="kpi amber"><b>{{ sources }}</b><span>Unique source IPs</span></div>
  <div class="kpi red"><b>{{ n_blocked }}</b><span>Blocked IPs</span></div>
  <div class="kpi green"><b>{{ avg_score }}%</b><span>Average abuse score, updated {{ now }}</span></div>
</div>

<section>
  <h2>Active blocks</h2>
  {% if blocked %}
  <table>
    <thead><tr><th>IP address</th><th>Country</th><th>Abuse score</th><th>Reason</th><th>Blocked at</th><th>Action</th></tr></thead>
    <tbody>
    {% for b in blocked %}
    {% set score = b.abuse_score or 0 %}
    <tr>
      <td class="mono">{{ b.ip }}</td>
      <td>{{ b.country or "Unknown" }}</td>
      <td class="{{ 'red' if score >= 75 else 'amber' if score >= 30 else 'green' }}">
        <span class="bar"><i style="width:{{ [score, 100]|min }}%"></i></span>{{ score }}</td>
      <td>{{ b.reason or "-" }}</td>
      <td class="mono">{{ b.blocked_at }}</td>
      <td><form method="post" action="{{ url_for('unban', ip=b.ip) }}">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <button type="submit">Unban</button></form></td>
    </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}<div class="empty">No IPs are blocked right now.</div>{% endif %}
</section>

<section>
  <h2>Latest 50 incidents</h2>
  {% if incidents %}
  <table>
    <thead><tr><th>ID</th><th>Timestamp</th><th>Source IP</th><th>Username</th><th>Status</th></tr></thead>
    <tbody>
    {% for i in incidents %}
    <tr>
      <td class="mono">{{ i.id }}</td><td class="mono">{{ i.timestamp }}</td>
      <td class="mono">{{ i.ip }}</td><td>{{ i.username }}</td>
      <td><span class="badge {{ i.status|tone }}">{{ i.status }}</span></td>
    </tr>
    {% endfor %}
    </tbody>
  </table>
  {% else %}<div class="empty">No incidents yet. Check that detector.py is running.</div>{% endif %}
</section>
</div>
</main>
<script>
async function refresh(){
  const state=document.getElementById("state"), label=document.getElementById("label");
  try{
    const r=await fetch("/",{cache:"no-store"});
    if(!r.ok) throw new Error(r.status);
    const doc=new DOMParser().parseFromString(await r.text(),"text/html");
    document.getElementById("live").replaceWith(doc.getElementById("live"));
    state.classList.remove("offline"); label.textContent="Live, refreshes every 5 s";
  }catch(e){
    state.classList.add("offline"); label.textContent="Connection lost, reload the page";
  }
  setTimeout(refresh,5000);
}
setTimeout(refresh,5000);
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(PAGE, csrf=CSRF_TOKEN, **load_data())


@app.route("/unban/<ip>", methods=["POST"])
def unban(ip):
    if not hmac.compare_digest(request.form.get("csrf", "").encode(), CSRF_TOKEN.encode()):
        abort(403)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        abort(400)

    try:
        with closing(connect()) as db:
            if not db.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip,)).fetchone():
                flash(f"{ip} is not in the block list.", "amber")
                return redirect(url_for("index"))

            result = subprocess.run(
                ["sudo", "ufw", "delete", "deny", "from", ip,
                 "to", "any", "port", "22"],
                check=False, capture_output=True, text=True,
                stdin=subprocess.DEVNULL, timeout=15)
            if result.returncode != 0:
                flash(f"UFW failed, {ip} is still listed: {result.stderr.strip()}", "red")
                return redirect(url_for("index"))

            with db:
                db.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
        flash(f"Unbanned {ip}. {result.stdout.strip()}", "green")
    except (sqlite3.Error, OSError, subprocess.TimeoutExpired) as exc:
        flash(f"Unban failed for {ip}: {exc}", "red")
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
