
from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from pathlib import Path
from datetime import datetime

from database import engine, get_db
from models import Base, SecurityEvent


# ============================================================
# DATABASE SETUP
# ============================================================

Base.metadata.create_all(bind=engine)


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI(title="Mini SIEM")


# ============================================================
# FRONTEND STATIC FILES
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "frontend" / "static"

app.mount(
    "/static",
    StaticFiles(directory=str(STATIC_DIR)),
    name="static"
)


# ============================================================
# HOME
# ============================================================

@app.get("/")
def home():
    return {
        "message": "Mini SIEM API is running"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


# ============================================================
# DASHBOARD UI
# ============================================================

@app.get("/ui")
def dashboard_ui():
    dashboard_file = STATIC_DIR / "dashboard.html"

    return FileResponse(
        path=str(dashboard_file),
        media_type="text/html",
        headers={"Cache-Control": "no-cache"}
    )


# ============================================================
# GET ALL SECURITY EVENTS
# ============================================================

@app.get("/events")
def get_events(
    db: Session = Depends(get_db)
):

    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.id.desc())
        .all()
    )

    return events


# ============================================================
# CREATE SECURITY EVENT
# ============================================================

def normalize_event_type(event_type: str | None) -> str | None:

    if not event_type:
        return event_type

    normalized = (
        event_type.strip()
        .upper()
        .replace("-", "_")
        .replace(" ", "_")
    )

    aliases = {
        "LOGIN_FAILED": "FAILED_LOGIN",
        "SSH_LOGIN_FAILED": "FAILED_LOGIN",
        "FAILED_SSH_LOGIN": "FAILED_LOGIN",
        "LOGIN_SUCCESS": "LOGIN_SUCCESS",
        "SSH_LOGIN_SUCCESS": "LOGIN_SUCCESS",
        "SUCCESSFUL_LOGIN": "LOGIN_SUCCESS",
    }

    return aliases.get(normalized, normalized)


def parse_timestamp(value) -> datetime | None:
    if not value:
        return None

    try:
        return datetime.fromisoformat(str(value).replace("Z", ""))
    except ValueError:
        return None


@app.post("/events")
def create_event(
    event: dict,
    db: Session = Depends(get_db)
):

    new_event = SecurityEvent(
        event_type=normalize_event_type(event.get("event_type")) or "SECURITY_EVENT",
        username=event.get("username"),
        source_ip=event.get("source_ip"),
        message=event.get("message") or "",
        severity=str(event.get("severity", "LOW")).upper()
    )

    parsed_ts = parse_timestamp(event.get("timestamp"))
    if parsed_ts is not None:
        new_event.timestamp = parsed_ts

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    return {
        "message": "Security event saved",
        "event_id": new_event.id
    }


@app.delete("/events/{event_id}")
def delete_event(
    event_id: int,
    db: Session = Depends(get_db)
):

    event = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id == event_id)
        .first()
    )

    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")

    db.delete(event)
    db.commit()

    return {"message": "Event deleted", "event_id": event_id}


@app.delete("/events")
def clear_events(
    db: Session = Depends(get_db)
):

    deleted = db.query(SecurityEvent).delete()
    db.commit()

    return {"message": "All events cleared", "deleted": deleted}


# ============================================================
# SECURITY ALERTS
# ============================================================

def is_failed_login(event_type: str | None) -> bool:

    if not event_type:
        return False

    return normalize_event_type(event_type) == "FAILED_LOGIN"


@app.get("/alerts")
def get_alerts(
    db: Session = Depends(get_db)
):

    events = db.query(SecurityEvent).all()

    failed_events = [
        event for event in events
        if is_failed_login(event.event_type)
    ]

    alerts = []

    # Group failed login attempts by source IP
    ip_counts = {}
    ip_usernames = {}

    for event in failed_events:

        ip = event.source_ip

        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

            if event.username:
                ip_usernames.setdefault(ip, set()).add(event.username)

    success_ips = {
        event.source_ip
        for event in events
        if normalize_event_type(event.event_type) == "LOGIN_SUCCESS" and event.source_ip
    }

    # Detection rules per source IP
    for ip, count in ip_counts.items():

        usernames = sorted(ip_usernames.get(ip, set()))
        severity = "HIGH" if count >= 5 else "MEDIUM"

        if count >= 3:
            alerts.append({
                "alert": "Possible brute-force attack" if count >= 5 else "Repeated failed login attempts",
                "category": "Brute Force" if count >= 5 else "Suspicious Activity",
                "source_ip": ip,
                "failed_attempts": count,
                "severity": severity
            })

        if len(usernames) >= 3:
            alerts.append({
                "alert": "Multiple usernames targeted from one IP",
                "category": "Password Spraying",
                "source_ip": ip,
                "failed_attempts": count,
                "targeted_users": usernames,
                "severity": "HIGH"
            })

        if count >= 3 and ip in success_ips:
            alerts.append({
                "alert": "Successful login after repeated failures",
                "category": "Possible Compromise",
                "source_ip": ip,
                "failed_attempts": count,
                "severity": "HIGH"
            })

    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    alerts.sort(key=lambda item: severity_order.get(item["severity"], 3))

    return alerts


# ============================================================
# NETWORK ACTIVITY
# ============================================================

@app.get("/network")
def network_activity(
    db: Session = Depends(get_db)
):

    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.id.desc())
        .all()
    )

    ip_stats = {}

    for event in events:

        ip = event.source_ip or "Unknown"

        if ip not in ip_stats:
            ip_stats[ip] = {
                "source_ip": ip,
                "total_events": 0,
                "failed_logins": 0,
                "successful_logins": 0,
                "high_severity": 0,
                "last_seen": None,
                "event_types": set()
            }

        stat = ip_stats[ip]

        stat["total_events"] += 1

        event_type = normalize_event_type(event.event_type)

        if event_type == "FAILED_LOGIN":
            stat["failed_logins"] += 1

        elif event_type == "LOGIN_SUCCESS":
            stat["successful_logins"] += 1

        if str(event.severity or "").upper() == "HIGH":
            stat["high_severity"] += 1

        if event.timestamp and (
            stat["last_seen"] is None
            or event.timestamp > stat["last_seen"]
        ):
            stat["last_seen"] = event.timestamp

        if event.event_type:
            stat["event_types"].add(event.event_type)

    result = []

    for stat in ip_stats.values():

        stat["event_types"] = sorted(stat["event_types"])

        stat["last_seen"] = (
            stat["last_seen"].isoformat()
            if stat["last_seen"]
            else None
        )

        result.append(stat)

    result.sort(
        key=lambda item: item["total_events"],
        reverse=True
    )

    return result


# ============================================================
# DASHBOARD API
# ============================================================

@app.get("/dashboard")
def dashboard():

    return {
        "status": "Mini SIEM Dashboard",
        "message": "Dashboard is working",
        "endpoints": {
            "events": "/events",
            "alerts": "/alerts",
            "dashboard": "/dashboard",
            "ui": "/ui"
        }
    }