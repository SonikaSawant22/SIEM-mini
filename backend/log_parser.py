import os
import subprocess
import requests
import re
import time
import hashlib


# ============================================================
# MINI SIEM - SSH LOG PARSER
# Mac -> SSH -> Kali Linux -> systemd journal
# ============================================================


# ============================================================
# CONFIGURATION
# ============================================================

API_URL = os.environ.get(
    "SIEM_API_URL",
    "https://mini-siem-5sgh.onrender.com/events"
)

KALI_USER = "sonika"
KALI_IP = "192.168.64.2"

SSH_TARGET = f"{KALI_USER}@{KALI_IP}"

POLL_INTERVAL = 5

processed_events = set()


# ============================================================
# DISPLAY HEADER
# ============================================================

def print_header():

    print("=" * 75)
    print("MINI SIEM - SSH LOG PARSER")
    print("=" * 75)

    print("Log source : Kali Linux systemd journal")
    print(f"Kali host  : {SSH_TARGET}")
    print(f"API URL    : {API_URL}")

    print("=" * 75)


# ============================================================
# GET SSH LOGS FROM KALI
# ============================================================

def get_ssh_logs():

    """
    Read SSH logs from Kali Linux.

    Mac
        |
        | SSH
        v
    Kali Linux
        |
        | journalctl
        v
    SSH logs
    """

    try:

        result = subprocess.run(

            [
                "ssh",

                "-o",
                "BatchMode=yes",

                SSH_TARGET,

                "sudo",
                "-n",
                "journalctl",

                "-u",
                "ssh",

                "--no-pager",

                "-n",
                "100"
            ],

            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:

            print("[!] Could not read SSH journal from Kali.")

            if result.stderr.strip():

                print(
                    f"    {result.stderr.strip()}"
                )

            return []

        return result.stdout.splitlines()


    except subprocess.TimeoutExpired:

        print("[!] SSH journal request timed out.")

        return []


    except Exception as e:

        print(
            f"[!] Error reading Kali SSH logs: {e}"
        )

        return []


# ============================================================
# CREATE UNIQUE EVENT ID
# ============================================================

def make_event_id(line):

    """
    Create a unique fingerprint for a journal entry.
    """

    return hashlib.sha256(
        line.strip().encode("utf-8")
    ).hexdigest()


# ============================================================
# PARSE SSH LOG
# ============================================================

def parse_ssh_line(line):

    """
    Convert a raw SSH log line into a SIEM event.

    Returns:
        dict -> security event
        None -> irrelevant log
    """

    if not line.strip():

        return None


    # ========================================================
    # IGNORE NORMAL SSH SERVICE MESSAGES
    # ========================================================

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


    # ========================================================
    # ACCEPTED SSH LOGIN
    # ========================================================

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


    # ========================================================
    # IMPORTANT FIX
    #
    # The Mac -> Kali connection uses public-key
    # authentication.
    #
    # Therefore every time the parser connects to Kali,
    # Kali generates:
    #
    # Accepted publickey for sonika from 192.168.64.1
    #
    # We DO NOT want those connections to become
    # SIEM login_success events.
    # ========================================================

    if accepted_match:

        login_method = accepted_match.group(1).lower()

        if login_method == "publickey":

            return None


    # ========================================================
    # PROCESS REAL SUCCESSFUL LOGIN
    #
    # Currently password and keyboard-interactive logins
    # are treated as successful login events.
    # ========================================================

    if accepted_match:

        login_method = accepted_match.group(1)

        username = accepted_match.group(2)

        source_ip = accepted_match.group(3)

        if source_ip == "::1":

            return None

        return {

            "event_type": "LOGIN_SUCCESS",

            "username": username,

            "source_ip": source_ip,

            "message":
                f"Successful SSH login for "
                f"{username} from {source_ip}",

            "severity": "LOW",

            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%S"
            )
        }


    # ========================================================
    # FAILED SSH PASSWORD
    # ========================================================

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

            "message":
                f"Failed SSH login for "
                f"{username} from {source_ip}",

            "severity": "HIGH",

            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%S"
            )
        }


    # ========================================================
    # AUTHENTICATION FAILURE
    #
    # Do not create another event for this because it usually
    # accompanies the failed password message.
    # ========================================================

    if "authentication failure" in line.lower():

        return None


    # ========================================================
    # IGNORE EVERYTHING ELSE
    # ========================================================

    return None


# ============================================================
# SEND EVENT TO FASTAPI
# ============================================================

def send_event(event):

    try:

        response = requests.post(

            API_URL,

            json=event,

            timeout=60
        )


        # ====================================================
        # SUCCESS
        # ====================================================

        if response.status_code in [200, 201]:

            print(

                f"[+] "
                f"{event['severity'].upper():6} | "
                f"{event['event_type']:15} | "
                f"{event['username']:12} | "
                f"{event['source_ip']:15} | "
                f"{event['message']}"
            )

            return True


        # ====================================================
        # API ERROR
        # ====================================================

        print(

            f"[!] API error "
            f"{response.status_code}: "
            f"{response.text}"
        )

        return False


    except requests.exceptions.ConnectionError:

        print()

        print(
            "[!] Cannot connect to Mini SIEM API."
        )

        print(
            f"    Make sure FastAPI is running at:"
        )

        print(
            f"    {API_URL}"
        )

        print()

        return False


    except requests.exceptions.Timeout:

        print(
            "[!] FastAPI request timed out."
        )

        return False


    except Exception as e:

        print(
            f"[!] Error sending event: {e}"
        )

        return False


# ============================================================
# PROCESS LOGS
# ============================================================

def process_logs():

    logs = get_ssh_logs()


    if not logs:

        return


    for line in logs:

        event_id = make_event_id(line)


        # ----------------------------------------------------
        # Already processed?
        # ----------------------------------------------------

        if event_id in processed_events:

            continue


        # ----------------------------------------------------
        # Parse log
        # ----------------------------------------------------

        event = parse_ssh_line(line)


        # ----------------------------------------------------
        # Ignore irrelevant logs
        # ----------------------------------------------------

        if event is None:

            processed_events.add(event_id)

            continue


        # ----------------------------------------------------
        # Send event (retry on next poll if delivery fails)
        # ----------------------------------------------------

        if send_event(event):

            processed_events.add(event_id)


# ============================================================
# INITIALIZE OLD LOGS
# ============================================================

def initialize_processed_events():

    """
    Ignore existing journal entries when parser starts.

    Only new SSH activity after startup will be processed.
    """

    print()

    print(
        "[*] Checking current Kali SSH journal..."
    )


    logs = get_ssh_logs()


    if not logs:

        print(
            "[!] Could not load existing SSH logs."
        )

        return False


    for line in logs:

        if line.strip():

            processed_events.add(
                make_event_id(line)
            )


    print(

        f"[*] Ignored "
        f"{len(processed_events)} existing journal entries."
    )


    print(
        "[*] Parser will monitor NEW SSH events only."
    )


    return True


# ============================================================
# TEST KALI CONNECTION
# ============================================================

def test_kali_connection():

    print()

    print(
        "[*] Testing connection to Kali..."
    )


    logs = get_ssh_logs()


    if logs:

        print(
            "[+] Successfully connected to Kali."
        )

        print(
            "[+] SSH journal is accessible."
        )

        return True


    print(
        "[!] Could not access Kali SSH journal."
    )

    return False


# ============================================================
# MAIN MONITORING LOOP
# ============================================================

def main():

    # --------------------------------------------------------
    # Header
    # --------------------------------------------------------

    print_header()


    # --------------------------------------------------------
    # Test Kali connection
    # --------------------------------------------------------

    if not test_kali_connection():

        print()

        print(
            "[!] SSH monitoring cannot start safely."
        )

        return


    # --------------------------------------------------------
    # Initialize existing logs
    # --------------------------------------------------------

    if not initialize_processed_events():

        print()

        print(
            "[!] Could not initialize SSH monitoring."
        )

        return


    # --------------------------------------------------------
    # Start monitoring
    # --------------------------------------------------------

    print()

    print(
        "[*] Monitoring SSH authentication events..."
    )

    print(
        "[*] Successful password logins = LOW"
    )

    print(
        "[*] Failed password logins     = HIGH"
    )

    print(
        f"[*] Poll interval              = "
        f"{POLL_INTERVAL} seconds"
    )

    print(
        "[*] Press Ctrl+C to stop."
    )

    print()


    # --------------------------------------------------------
    # Continuous monitoring
    # --------------------------------------------------------

    try:

        while True:

            process_logs()

            time.sleep(POLL_INTERVAL)


    except KeyboardInterrupt:

        print()

        print("=" * 75)

        print(
            "SSH monitoring stopped."
        )

        print("=" * 75)


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":

    main()