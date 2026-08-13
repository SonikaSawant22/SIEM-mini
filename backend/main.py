from fastapi import FastAPI, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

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

app.mount(
    "/static",
    StaticFiles(directory="frontend/static"),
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


# ============================================================
# DASHBOARD UI
# ============================================================

@app.get("/ui")
def dashboard_ui():
    return FileResponse(
        "frontend/static/dashboard.html"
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

@app.post("/events")
def create_event(
    event: dict,
    db: Session = Depends(get_db)
):

    new_event = SecurityEvent(
        event_type=event.get("event_type"),
        username=event.get("username"),
        source_ip=event.get("source_ip"),
        message=event.get("message"),
        severity=event.get("severity", "LOW")
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    return {
        "message": "Security event saved",
        "event_id": new_event.id
    }


# ============================================================
# SECURITY ALERTS
# ============================================================

@app.get("/alerts")
def get_alerts(
    db: Session = Depends(get_db)
):

    events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.event_type == "FAILED_LOGIN"
        )
        .all()
    )

    alerts = []

    # Count failed login attempts by IP
    ip_counts = {}

    for event in events:

        ip = event.source_ip

        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    # Detect possible brute-force attacks
    for ip, count in ip_counts.items():

        if count >= 3:

            alerts.append({
                "alert": "Possible brute-force attack",
                "source_ip": ip,
                "failed_attempts": count,
                "severity": "HIGH"
            })

    return alerts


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