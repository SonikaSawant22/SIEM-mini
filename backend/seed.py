from database import SessionLocal
from models import SecurityEvent

db = SessionLocal()

event = SecurityEvent(
    event_type="SSH_LOGIN_FAILED",
    username="testuser",
    source_ip="192.168.1.100",
    message="Failed SSH login attempt",
    severity="HIGH"
)

db.add(event)
db.commit()

print("Test security event added successfully!")

db.close()