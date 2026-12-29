"""
Mini SIEM - Kali Local SSH Log Agent

Runs ON Kali Linux (no Mac required).
Reads local ssh journal entries and posts new security events directly
to the Mini SIEM API (e.g. the deployed Render service).

Usage (on Kali):
    python3 kali_agent.py

Optional environment variable to override the API URL:
    SIEM_API_URL=http://127.0.0.1:8000/events python3 kali_agent.py
"""

import hashlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request


# ============================================================
# CONFIGURATION
# ============================================================

API_URL = os.environ.get(
    "SIEM_API_URL",
    "https://mini-siem-5sgh.onrender.com/events"
)

POLL_INTERVAL = 5

processed_events = set()


# ============================================================
# READ SSH JOURNAL LOCALLY
# ============================================================

def get_ssh_logs():

    commands = [
        ["sudo", "-n", "/usr/bin/journalctl", "-u", "ssh", "--no-pager", "-n", "100"],
        ["journalctl", "-u", "ssh", "--no-pager", "-n", "100"],
    ]

    for cmd in commands:

        try:

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.splitlines()

        except Exception as e:
            print(f"[!] Error reading journal: {e}")

    print("[!] Could not read SSH journal (need journal access).")
    return []


# ============================================================
# EVENT HELPERS
# ============================================================

def make_event_id(line):
    return hashlib.sha256(line.strip().encode("utf-8")).hexdigest()


def parse_ssh_line(line):

    if not line.strip():
        return None

    ignored_patterns = [
        "Server listening on",
        "Started ssh.service",
        "Starting ssh.service",
        "session opened",
        "session closed",
        "Connection closed",
        "Received signal",
        "Stopping ssh.service",
        "Stopped ssh.service",
        "pam_unix(sshd:session)"
    ]

    for pattern in ignored_patterns:
        if pattern.lower() in line.lower():
            return None

    accepted_match = re.search(
        r"Accepted\s+"
        r"(password|publickey|keyboard-interactive)"
        r"\s+for\s+"
        r"(\S+)"
        r"\s+from\s+"
        r"(\S+)",
        line,
        re.IGNORECASE
    )

    if accepted_match and accepted_match.group(1).lower() == "publickey":
        return None

    if accepted_match:

        username = accepted_match.group(2)
        source_ip = accepted_match.group(3)

        if source_ip == "::1":
            return None

        return {
            "event_type": "LOGIN_SUCCESS",
            "username": username,
            "source_ip": source_ip,
            "message": f"Successful SSH login for {username} from {source_ip}",
            "severity": "LOW",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")
        }

    failed_match = re.search(
        r"Failed\s+password\s+for\s+"
        r"(?:invalid\s+user\s+)?"
        r"(\S+)"
        r"\s+from\s+"
        r"(\S+)",
        line,
        re.IGNORECASE
    )

    if failed_match:

        username = failed_match.group(1)
        source_ip = failed_match.group(2)

        if source_ip == "::1":
            return None

        return {
            "event_type": "FAILED_LOGIN",
            "username": username,
            "source_ip": source_ip,
            "message": f"Failed SSH login for {username} from {source_ip}",
            "severity": "HIGH",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")
        }

    return None


def send_event(event):

    payload = json.dumps(event).encode("utf-8")
    request = urllib.request.Request(
        API_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:

        with urllib.request.urlopen(request, timeout=60) as response:

            if response.status in (200, 201):

                print(
                    f"[+] {event['severity']:6} | "
                    f"{event['event_type']:15} | "
                    f"{event['username']:12} | "
                    f"{event['source_ip']:15} | "
                    f"{event['message']}",
                    flush=True
                )
                return True

            print(f"[!] API status {response.status}", flush=True)
            return False

    except urllib.error.HTTPError as e:
        print(f"[!] API error {e.code}: {e.read().decode('utf-8', errors='replace')}", flush=True)
        return False

    except Exception as e:
        print(f"[!] Error sending event: {e}", flush=True)
        return False


def process_logs():

    logs = get_ssh_logs()

    for line in logs:

        event_id = make_event_id(line)

        if event_id in processed_events:
            continue

        event = parse_ssh_line(line)

        if event is None:
            processed_events.add(event_id)
            continue

        if send_event(event):
            processed_events.add(event_id)


def main():

    print("=" * 70, flush=True)
    print("MINI SIEM - KALI LOCAL AGENT", flush=True)
    print(f"API URL : {API_URL}", flush=True)
    print("=" * 70, flush=True)

    logs = get_ssh_logs()

    for line in logs:
        if line.strip():
            processed_events.add(make_event_id(line))

    print(f"[*] Ignored {len(processed_events)} existing entries.", flush=True)
    print(f"[*] Monitoring NEW SSH events every {POLL_INTERVAL}s... (Ctrl+C to stop)", flush=True)

    try:
        while True:
            process_logs()
            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\n[*] Stopped.", flush=True)


if __name__ == "__main__":
    main()
