from sqlalchemy import Column, Integer, String, DateTime
from datetime import datetime

from database import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    event_type = Column(String)
    username = Column(String, nullable=True)
    source_ip = Column(String, nullable=True)
    message = Column(String)
    severity = Column(String, default="LOW")