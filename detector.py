import time, re, sqlite3, subprocess, requests
from datetime import datetime, timedelta

LOG_FILE = "/var/log/auth.log"
DB_FILE = "incidents.db"
THRESHOLD = 3
WINDOW_SECONDS = 60

DISCORD_WEBHOOK = "https://discord.com/api/webhooks/1586384849638531245/9dJ1YnPjVFf9ipiglyFo_feF_NZubD9Fc4U7NJiOsEmffC6NPdQvrdV0nO9kJi_3rR77"
ABUSEIPDB_KEY = "8f8ebf67b4d8fb93ce6c6a40c61bf2e36f12ec5826e9e767af399309092b13bfbd088401d2147188"

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY, timestamp TEXT, ip TEXT, username TEXT, status TEXT)")
        conn.execute("CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, blocked_at TEXT, reason TEXT, country TEXT, abuse_score INTEGER)")

def check_threat_intel(ip):
    if ip.startswith(("192.168.", "10.", "172.", "127.")) or "YOUR_" in ABUSEIPDB_KEY:
        return "Local/Lab", 0
    try:
        res = requests.get(
            "https://abuseipdb.com",
            headers={"Accept": "application/json", "Key": ABUSEIPDB_KEY},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=4
        ).json()["data"]
        return res.get("countryCode", "Unknown"), res.get("abuseConfidenceScore", 0)
    except Exception:
        return "Offline", 0

def send_discord_alert(ip, username, country, score):
    if "YOUR_" in DISCORD_WEBHOOK:
        return
    payload = {
        "embeds": [{
            "title": "🚨 Mini-SIEM Alert: Attacker Banned!",
            "color": 15158332,
            "fields": [
                {"name": "Attacker IP", "value": f"`{ip}`", "inline": True},
                {"name": "Target User", "value": f"`{username}`", "inline": True},
                {"name": "Location / Threat Score", "value": f"{country} ({score}% Abuse Score)", "inline": False},
                {"name": "Action Taken", "value": "Blocked at UFW Rule #1 (Port 22)", "inline": False}
            ]
        }]
    }
    try:
        requests.post(DISCORD_WEBHOOK, json=payload, timeout=4)
    except Exception as e:
        print(f"[-] Discord alert failed: {e}")

def block_ip(ip, username):
    with sqlite3.connect(DB_FILE) as conn:
        if conn.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip,)).fetchone():
            return
        country, score = check_threat_intel(ip)
        subprocess.run(["sudo", "ufw", "insert", "1", "deny", "from", ip, "to", "any", "port", "22"], check=True)
        conn.execute("INSERT INTO blocked_ips VALUES (?, ?, ?, ?, ?)",
                     (ip, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "SSH Brute-Force", country, score))
    print(f"[+] BANNED: {ip} | Origin: {country} | Threat Score: {score}%")
    send_discord_alert(ip, username, country, score)

def log_attempt(ip, username):
    now = datetime.now()
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("INSERT INTO incidents (timestamp, ip, username, status) VALUES (?, ?, ?, ?)",
                     (now.strftime("%Y-%m-%d %H:%M:%S"), ip, username, "FAILED_LOGIN"))
        count = conn.execute("SELECT COUNT(*) FROM incidents WHERE ip = ? AND timestamp >= ?",
                             (ip, (now - timedelta(seconds=WINDOW_SECONDS)).strftime("%Y-%m-%d %H:%M:%S"))).fetchone()[0]
    print(f"[*] Failed SSH | IP: {ip} | User: {username} | Count: {count}/{THRESHOLD}")
    if count >= THRESHOLD:
        block_ip(ip, username)

if __name__ == "__main__":
    init_db()
    pattern = re.compile(r"Failed (?:password|none) for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
    print("[*] Mini-SIEM + SOAR Sensor active...")
    with open(LOG_FILE, "r") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            m = pattern.search(line)
            if m:
                log_attempt(m.group(2), m.group(1))
