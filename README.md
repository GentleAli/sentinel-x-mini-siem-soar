SENTINEL-X: Lightweight Mini-SIEM and SOAR

A lightweight intrusion detection and automated response tool built in Python for Linux environments with limited disk and memory resources.

Features

• Log Monitoring: Parses /var/log/auth.log in real time using Python and regular expressions to detect failed SSH login attempts (Failed password and Failed none).
• Event Storage: Logs authentication attempts and firewall bans into a local SQLite database (incidents.db).
• Automated Blocking: Adds a drop rule to UFW (ufw insert 1 deny) after 3 failed login attempts within 60 seconds.
• Threat Intelligence and Alerts: Queries the AbuseIPDB API for IP geolocation and abuse scores, and sends alerts via a Discord webhook.
• Web Dashboard: A Flask web interface to view recent logs, monitor blocked IPs, and unban addresses.

Screenshots

• sentinel-x-mini-siem-soar/dashboard.png.png
• sentinel-x-mini-siem-soar/dashboard.png (2).png
• sentinel-x-mini-siem-soar/discord_alert.png.png

Setup and Usage

1. Install dependencies:bash
sudo apt update && sudo apt install -y python3-flask python3-requests ufw
Use code with caution.
2. Add your DISCORD_WEBHOOK URL and ABUSEIPDB_KEY in detector.py.
3. Start the detector and web dashboard:bash
sudo python3 detector.py &
sudo python3 app.py
Use code with caution.
4. Open http://<SERVER_IP>:5000 in a browser.
