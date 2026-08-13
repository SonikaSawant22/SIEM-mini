import re
import subprocess
import requests

# ============================================================
# Mini-SIEM Configuration
# ============================================================

API_URL = "http://127.0.0.1:8000/events"

KALI_USER = "sonika"
KALI_IP = "192.168.64.2"


# ============================================================
# Get SSH logs from Kali
# ============================================================

def get_kali_ssh_logs():

    print("\nConnecting to Kali...")
    print(f"Target: {KALI_USER}@{KALI_IP}")

    command = [
        "ssh",
        f"{KALI_USER}@{KALI_IP}",
        "sudo",
        "-n",
        "journalctl",
        "-u",
        "ssh",
        "--no-pager",
        "-n",
        "50"
    ]

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:

            print("\n❌ Could not retrieve Kali SSH logs.")
            print(result.stderr)

            return ""

        print("✅ Successfully retrieved Kali SSH logs.")

        return result.stdout

    except subprocess.TimeoutExpired:

        print("❌ SSH connection timed out.")

        return ""

    except Exception as e:

        print("❌ SSH error:", e)

        return ""


# ============================================================
# Parse Failed SSH Login Events
# ============================================================

def parse_logs(log_text):

    events = []

    for line in log_text.splitlines():

        # Only process failed SSH authentication attempts
        if "Failed password" not in line:
            continue

        # Example:
        #
        # Failed password for invalid user wronguser
        # from 192.168.64.1 port 49246 ssh2
        #
        # OR
        #
        # Failed password for sonika
        # from 192.168.64.1 port 49246 ssh2

        match = re.search(
            r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)",
            line
        )

        if not match:
            continue

        username = match.group(1)
        source_ip = match.group(2)

        event = {
            "event_type": "FAILED_LOGIN",
            "username": username,
            "source_ip": source_ip,
            "message": "Failed SSH login detected",
            "severity": "HIGH"
        }

        events.append(event)

    return events


# ============================================================
# Send Event to FastAPI
# ============================================================

def send_event(event):

    try:

        response = requests.post(
            API_URL,
            json=event,
            timeout=5
        )

        if response.status_code in [200, 201]:

            print("\n✅ Event sent successfully:")
            print(event)

        else:

            print("\n❌ Failed to send event:")
            print(response.status_code)
            print(response.text)

    except requests.exceptions.ConnectionError:

        print("\n❌ Could not connect to Mini-SIEM API.")
        print("Make sure FastAPI is running on:")
        print(API_URL)

    except Exception as e:

        print("\n❌ API error:", e)


# ============================================================
# Main
# ============================================================

if __name__ == "__main__":

    print("\n" + "=" * 50)
    print("       Mini-SIEM Linux SSH Log Monitor")
    print("=" * 50)

    # --------------------------------------------------------
    # Get logs from Kali
    # --------------------------------------------------------

    log_text = get_kali_ssh_logs()

    if not log_text:

        print("\n⚠️ No SSH logs retrieved.")
        exit()

    # --------------------------------------------------------
    # Parse logs
    # --------------------------------------------------------

    events = parse_logs(log_text)

    print(f"\n🔎 Detected {len(events)} failed SSH login(s).\n")

    # --------------------------------------------------------
    # Send events to FastAPI
    # --------------------------------------------------------

    if not events:

        print("✅ No failed SSH login attempts detected.")

    else:

        for event in events:

            print("Detected:", event)

            send_event(event)

    print("\n" + "=" * 50)
    print("Monitoring cycle completed.")
    print("=" * 50)